//! Lifter's pre-passes over the whole function (tools/lift2il.py lines 2339-3015): TLS, division by a constant,
//! strlen, and __int64 values in register / memory pairs.

use crate::image::{Op, OP_IMM, OP_MEM, OP_REG};
use crate::lifter::*;
use crate::py::{head, raise};
use indexmap::IndexMap;
use std::collections::{BTreeSet, HashMap};

fn ri(v: f64) -> Option<i128> {
    // Python round() of a float: half to even
    if !v.is_finite() || v.abs() > 1e25 {
        return None;
    }
    Some(v.round_ties_even() as i128)
}

impl Lifter {
    /// `mov a, [_tls_index]; mov b, fs:[0x2c]; mov c, [b + a*4]`: c is this thread's TLS block.
    pub fn find_tls(&mut self) {
        self.tls_base = BTreeSet::new();
        let ins = self.ins.clone();
        for k in 0..ins.len().saturating_sub(1) {
            let i = &ins[k];
            if !(i.mnemonic == "mov" && i.op_str.contains("fs:[0x2c]")) {
                continue;
            }
            let b = i.op_str.split(',').next().unwrap();
            let j = (k + 1..(k + 4).min(ins.len())).find(|&q| ins[q].mnemonic == "mov" && ins[q].operands[1].typ == OP_MEM &&
                ins[q].operands[1].mem.base != 0 && self.rn(ins[q].operands[1].mem.base) == b && ins[q].operands[1].mem.scale == 4);
            let Some(j) = j else { continue };
            let a = self.rn(ins[j].operands[1].mem.index);
            let pre = format!("{}, dword ptr [0x", a);
            let q = (k.saturating_sub(3)..j).find(|&q| ins[q].mnemonic == "mov" && ins[q].op_str.starts_with(&pre));
            let Some(q) = q else { continue };
            self.skip.insert(q);
            self.skip.insert(k);
            self.tls_base.insert(j);
            self.skip.insert(j);
        }
    }

    /// cl's division by a constant, found before the walk.
    pub fn find_divs(&mut self) -> HashMap<usize, (Op, i64, bool, usize, Reg)> {
        let mut out = HashMap::new();
        let mut blk: HashMap<usize, usize> = HashMap::new();
        for (n, b) in self.bl.iter().enumerate() {
            for &k in b {
                blk.insert(k, n);
            }
        }
        let ins = self.ins.clone();
        for (k, i) in ins.iter().enumerate() {
            if !(i.mnemonic == "imul" || i.mnemonic == "mul") || i.operands.len() != 1 {
                continue;
            }
            let Some(defs) = self.reach_defs.get(&(k, "eax")) else { continue };
            if defs.len() != 1 {
                continue;
            }
            let Some(km) = defs.iter().next().unwrap().idx() else { continue };
            if blk.get(&km) != blk.get(&k) {
                continue;
            }
            let mi = &ins[km];
            if !(mi.mnemonic == "mov" && mi.op_str.starts_with("eax, ") && mi.operands[1].typ == OP_IMM) {
                continue;
            }
            let mm = mi.operands[1].imm & 0xFFFFFFFF;
            let xop = i.operands[0].clone();
            let mut src: Option<Reg> = if xop.typ == OP_REG { Some(full(self.rn(xop.reg))) } else { None };
            if src == Some("eax") {
                continue;
            }
            if src == Some("edx") {
                src = None;
            }
            let signed = i.mnemonic == "imul";
            let mut watch: BTreeSet<Reg> = ["edx"].into_iter().collect();
            let mut steps: Vec<usize> = vec![];
            let (mut j, mut t, mut fix, mut sh, mut dreg): (usize, Option<Reg>, i64, i64, Reg) = (k + 1, None, 0, 0, "edx");
            let mut want: Vec<&str> = if signed { vec!["fix", "shift", "mov", "shr31", "add"] } else { vec!["fix", "shift"] };
            while j < ins.len() && blk.get(&j) == blk.get(&k) && !want.is_empty() {
                let x = &ins[j];
                let o = x.op_str.as_str();
                let (rd, wr) = &self.acc[j];
                let w0 = want[0];
                if w0 == "fix" && (x.mnemonic == "add" || x.mnemonic == "sub") && o.starts_with("edx, ") &&
                    (x.operands[1].typ == OP_REG || x.operands[1].typ == OP_MEM) &&
                    (match src { Some(s) => o == format!("edx, {}", s), None => x.operands[1].typ == OP_MEM }) {
                    fix = if x.mnemonic == "add" { 1 } else { -1 };
                    steps.push(j);
                    want.remove(0);
                } else if (w0 == "fix" || w0 == "shift") && x.mnemonic == (if signed { "sar" } else { "shr" }) &&
                    o.starts_with(&format!("{}, ", if !signed && t.is_some() { t.unwrap() } else { "edx" })) && x.operands[1].typ == OP_IMM {
                    sh = x.operands[1].imm;
                    steps.push(j);
                    let p = want.iter().position(|w| *w == "shift").unwrap();
                    want = want[p + 1..].to_vec();
                    if !signed && t.is_some() {
                        dreg = t.unwrap();
                    }
                } else if !signed && t.is_none() && !want.is_empty() && (w0 == "fix" || w0 == "shift") && x.mnemonic == "mov" &&
                    o.ends_with(", edx") && x.operands[0].typ == OP_REG {
                    let r = full(self.rn(x.operands[0].reg));
                    t = Some(r);
                    watch.insert(r);
                    steps.push(j);
                } else if signed && matches!(w0, "fix" | "shift" | "mov") && x.mnemonic == "mov" && o.ends_with(", edx") &&
                    x.operands[0].typ == OP_REG {
                    let r = full(self.rn(x.operands[0].reg));
                    t = Some(r);
                    watch.insert(r);
                    steps.push(j);
                    let p = want.iter().position(|w| *w == "mov").unwrap();
                    want = want[p + 1..].to_vec();
                } else if signed && w0 == "shr31" && x.mnemonic == "shr" && o == format!("{}, 0x1f", t.unwrap_or_else(|| raise("TypeError", "unsupported operand type(s) for +: 'NoneType' and 'str'"))) {
                    steps.push(j);
                    want.remove(0);
                } else if signed && w0 == "add" && x.mnemonic == "add" && {
                    let mut a: Vec<String> = o.replace(' ', "").split(',').map(String::from).collect();
                    a.sort();
                    let mut b = vec![t.unwrap_or("").to_string(), "edx".to_string()];
                    b.sort();
                    a == b
                } {
                    dreg = crate::py::intern(o.split(',').next().unwrap());
                    steps.push(j);
                    want.clear();
                } else if x.mnemonic == "call" || x.mnemonic == "ret" || x.mnemonic.starts_with('j') ||
                    rd.iter().chain(wr.iter()).any(|r| watch.contains(r)) {
                    break;
                } else if src.map_or(false, |s| wr.contains(s)) && !want.is_empty() && want[0] == "fix" {
                    want.remove(0);
                }
                j += 1;
            }
            if signed && !want.is_empty() {
                continue;
            }
            let kend = *steps.last().unwrap_or(&k);
            let chain: BTreeSet<usize> = std::iter::once(k).chain(steps.iter().copied()).collect();
            let others: BTreeSet<Reg> = if signed {
                ["eax", "edx"].into_iter().chain(t).filter(|r| *r != dreg).collect()
            } else {
                ["eax", "edx"].into_iter().filter(|r| *r != dreg).collect()
            };
            let read_outside = |d: Def| self.readers(d).into_iter().any(|kk| !chain.contains(&kk) && ins[kk].mnemonic != "ret");
            if chain.iter().any(|&s2| others.iter().filter(|r| self.acc[s2].1.contains(*r)).any(|r| read_outside(Def::at(s2, r)))) {
                continue;
            }
            if signed && !self.acc[kend].1.contains(dreg) {
                continue;
            }
            let d: i128;
            if signed {
                let msg = if mm & 0x80000000 != 0 { mm - (1i64 << 32) } else { mm } as i128;
                let meff = msg + fix as i128 * (1i128 << 32);
                if meff == 0 {
                    continue;
                }
                let Some(dd) = ri(2f64.powi((32 + sh) as i32) / meff as f64) else { continue };
                d = dd;
                let q = |x: i128| -> i128 {
                    let hi = (x * msg) >> 32;
                    let hi = shr(hi + fix as i128 * x, sh);
                    hi + if hi < 0 { 1 } else { 0 }
                };
                let tdiv = |x: i128, dv: i128| -> i128 {
                    let r = x.abs() / dv.abs();
                    if (x < 0) == (dv < 0) { r } else { -r }
                };
                let ad = d.abs();
                let samples = [0, 1, ad - 1, ad, ad + 1, 12345, 7 * ad + 3, (1i128 << 31) - 1, -1, -ad, -(1i128 << 31), 99991, -77777,
                               3 * ad - 1, -(5 * ad) - 1];
                if ad < 2 || samples.iter().any(|&x| q(x) != tdiv(x, d)) {
                    continue;
                }
            } else {
                if fix != 0 {
                    continue;
                }
                d = if mm != 0 {
                    match ri(2f64.powi((32 + sh) as i32) / mm as f64) {
                        Some(v) => v,
                        None => continue,
                    }
                } else {
                    0
                };
                let samples = [0, 1, d - 1, d, d + 1, 12345, 7 * d + 3, (1i128 << 32) - 1, 1i128 << 31, 99991, 3 * d - 1];
                if d < 2 || samples.iter().any(|&x| shr((x * mm as i128) >> 32, sh) != x.div_euclid(d)) {
                    continue;
                }
            }
            out.insert(k, (xop, d as i64, signed, kend, dreg));
            self.skip.insert(km);
            self.skip.extend(steps.iter().copied());
        }
        out
    }

    /// Are o1 (at k1) and o2 (at k2) the low and high dwords of one 8-byte memory operand?
    pub fn mem_pair(&self, k1: usize, o1: &Op, k2: usize, o2: &Op) -> bool {
        if o1.typ != OP_MEM || o2.typ != OP_MEM || o1.size != 4 || o2.size != 4 {
            return false;
        }
        let (m1, m2) = (&o1.mem, &o2.mem);
        if (m1.base, m1.index, m1.scale, m1.segment) != (m2.base, m2.index, m2.scale, m2.segment) || m2.disp != m1.disp + 4 {
            return false;
        }
        for r in [m1.base, m1.index] {
            if r != 0 && !matches!(self.rn(r), "esp" | "ebp") {
                let n = full(self.rn(r));
                if self.reach_defs.get(&(k1, n)) != self.reach_defs.get(&(k2, n)) {
                    return false;
                }
            }
        }
        true
    }

    /// The 32-bit value of an immediate, or of a register whose one definition is `mov r, imm` / `xor r, r`.
    pub fn const_of(&self, k: usize, op: &Op) -> Option<i64> {
        if op.typ == OP_IMM {
            return Some(op.imm & 0xFFFFFFFF);
        }
        if op.typ != OP_REG {
            return None;
        }
        let d = self.one_def(k, full(self.rn(op.reg)))?;
        let i = &self.ins[d];
        if i.mnemonic == "mov" && i.operands[1].typ == OP_IMM && i.operands[0].size == 4 {
            return Some(i.operands[1].imm & 0xFFFFFFFF);
        }
        if i.mnemonic == "xor" && i.operands[1].typ == OP_REG && i.operands[0].reg == i.operands[1].reg {
            return Some(0);
        }
        None
    }

    /// cl's strlen intrinsic -> {index of the sub: (index of the lea, p)}.
    pub fn find_strlens(&mut self) -> HashMap<usize, (usize, Reg)> {
        let mut out = HashMap::new();
        let ins = self.ins.clone();
        for b in self.bl.clone() {
            if b.len() != 4 {
                continue;
            }
            let k0 = b[0];
            let (i0, i1, i2, i3) = (&ins[b[0]], &ins[b[1]], &ins[b[2]], &ins[b[3]]);
            if !(i0.mnemonic == "mov" && i0.operands.len() == 2 && i0.operands[0].typ == OP_REG && i0.operands[0].size == 1 &&
                i0.operands[1].typ == OP_MEM && i0.operands[1].size == 1) {
                continue;
            }
            let mm = &i0.operands[1].mem;
            if mm.base == 0 || mm.index != 0 || mm.disp != 0 {
                continue;
            }
            let (p, c) = (self.rn(mm.base), self.rn(i0.operands[0].reg));
            if !((i1.mnemonic == "inc" && i1.op_str == p) || (i1.mnemonic == "add" && i1.op_str == format!("{}, 1", p))) ||
                i2.mnemonic != "test" || i2.op_str != format!("{0}, {0}", c) || i3.mnemonic != "jne" ||
                i3.operands[0].typ != OP_IMM || i3.operands[0].imm != i0.address || b[3] + 1 >= ins.len() {
                continue;
            }
            let ks = b[3] + 1;
            let sb = &ins[ks];
            if sb.mnemonic != "sub" || !sb.op_str.starts_with(&format!("{}, ", p)) || sb.operands[1].typ != OP_REG {
                continue;
            }
            let dreg = self.rn(sb.operands[1].reg);
            let kl = self.one_def(ks, dreg);
            let Some(kl) = kl else { continue };
            if kl >= k0 || ins[kl].mnemonic != "lea" || ins[kl].op_str != format!("{}, [{} + 1]", dreg, p) {
                continue;
            }
            if (kl + 1..k0).any(|j| self.regs(&ins[j]).1.contains(p)) {
                continue;
            }
            let r1: BTreeSet<usize> = self.readers(Def::at(kl, dreg)).into_iter().collect();
            if r1 != [ks].into_iter().collect() || self.readers(Def::at(k0, full(c))).into_iter().any(|x| x != b[2]) ||
                self.readers(Def::at(b[1], p)).into_iter().any(|x| x != k0 && x != b[1] && x != ks) {
                continue;
            }
            out.insert(ks, (kl, p));
            self.skip.insert(kl);
            self.skip.extend(b.iter().copied());
        }
        out
    }

    /// Instructions that read the value defined at d = (index, reg).
    pub fn readers(&self, d: Def) -> Vec<usize> {
        let r = d.r;
        let mut out = vec![];
        for (&(kk, rr), ds) in &self.reach_defs {
            if rr == r && ds.contains(&d) {
                let i = &self.ins[kk];
                let rd: BTreeSet<Reg> = i.regs_read.iter().map(|&x| full(self.rn(x as u32))).collect();
                if rd.contains(r) || i.mnemonic == "ret" || (r != "ecx" && (i.mnemonic == "call" || self.is_tailjmp(i))) {
                    out.push(kk);
                }
            }
        }
        out
    }

    pub fn one_def(&self, k: usize, r: Reg) -> Option<usize> {
        let ds = self.reach_defs.get(&(k, r))?;
        if ds.len() != 1 {
            return None;
        }
        ds.iter().next().unwrap().idx()
    }

    /// The 64-bit value of the pair (ol at kl, oh at kh). Registers loaded for it go in used (index, reg).
    pub fn pair_value(&self, kl: usize, ol: &Op, kh: usize, oh: &Op, used: &mut Vec<(usize, Reg)>, depth: i64) -> Option<PV> {
        let (cl_, ch_) = (self.const_of(kl, ol), self.const_of(kh, oh));
        if let (Some(cl_), Some(ch_)) = (cl_, ch_) {
            let v = ((ch_ as u64) << 32) | cl_ as u64;
            return Some(PV::Imm(v as i64));
        }
        if ch_ == Some(0) && (ol.typ == OP_REG || ol.typ == OP_MEM) && oh.typ == OP_REG {
            return Some(PV::Zx(kl, ol.clone()));
        }
        if self.mem_pair(kl, ol, kh, oh) {
            return Some(PV::Mem(kl, ol.clone()));
        }
        if oh.typ == OP_IMM && oh.imm & 0xFFFFFFFF == 0 && (ol.typ == OP_REG || ol.typ == OP_MEM) {
            return Some(PV::Zx(kl, ol.clone()));
        }
        if (ol.typ == OP_REG) != (oh.typ == OP_REG) && ol.typ != OP_IMM && oh.typ != OP_IMM {
            let ol_is = ol.typ == OP_REG;
            let (kr, orr) = if ol_is { (kl, ol) } else { (kh, oh) };
            let r = full(self.rn(orr.reg));
            let d = self.one_def(kr, r)?;
            if self.ins[d].mnemonic != "mov" || self.ins[d].operands[1].typ != OP_MEM {
                return None;
            }
            let dop = &self.ins[d].operands[1];
            let ml = if ol_is { (d, dop) } else { (kl, ol) };
            let mh = if !ol_is { (d, dop) } else { (kh, oh) };
            if !self.mem_pair(ml.0, ml.1, mh.0, mh.1) {
                return None;
            }
            used.push((d, r));
            return Some(PV::Mem(ml.0, ml.1.clone()));
        }
        if ol.typ == OP_REG && oh.typ == OP_REG {
            let (rl, rh) = (full(self.rn(ol.reg)), full(self.rn(oh.reg)));
            let dh = self.one_def(kh, rh);
            if let Some(dh) = dh {
                if self.ins[dh].mnemonic == "cdq" && rl == "eax" && rh == "edx" &&
                    self.reach_defs.get(&(dh, "eax")) == self.reach_defs.get(&(kl, "eax")) {
                    return Some(PV::Sx(kl, ol.clone()));
                }
            }
            let (dl, dh) = (self.one_def(kl, rl), self.one_def(kh, rh));
            let (Some(dl), Some(dh)) = (dl, dh) else { return None };
            if let Some(t) = self.preg.get(&(dl, dh)) {
                return Some(PV::Ptemp(t.clone()));
            }
            let (il, ih) = (&self.ins[dl], &self.ins[dh]);
            if il.mnemonic == "mov" && ih.mnemonic == "mov" && il.operands[1].typ == OP_REG && ih.operands[1].typ == OP_REG && depth < 4 {
                let mut u2 = vec![];
                let v = self.pair_value(dl, &il.operands[1], dh, &ih.operands[1], &mut u2, depth + 1);
                if let Some(v) = v {
                    if matches!(v, PV::Call(_) | PV::Ptemp(_) | PV::Mem(..)) {
                        used.push((dl, rl));
                        used.push((dh, rh));
                        used.extend(u2);
                        return Some(v);
                    }
                }
            }
            if il.mnemonic == "mov" && ih.mnemonic == "mov" && self.mem_pair(dl, &il.operands[1], dh, &ih.operands[1]) {
                used.push((dl, rl));
                used.push((dh, rh));
                return Some(PV::Mem(dl, il.operands[1].clone()));
            }
            if dl == dh && il.mnemonic == "call" && rl == "eax" && rh == "edx" {
                return Some(PV::Call(dl));
            }
            if ih.mnemonic == "cdq" && rl == "eax" && rh == "edx" && self.one_def(dh, "eax") == Some(dl) {
                return Some(PV::Sx(kl, ol.clone()));
            }
            if ih.mnemonic == "xor" && ih.operands[0].reg == ih.operands[1].reg {
                return Some(PV::Zx(kl, ol.clone()));
            }
            let (ml, mh) = (self.origin(kl, ol), self.origin(kh, oh));
            if let (Some(ml), Some(mh)) = (ml, mh) {
                if self.mem_pair(ml.0, &ml.1, mh.0, &mh.1) && self.esp_still(ml.0, mh.0) {
                    return Some(PV::Mem(ml.0, ml.1));
                }
            }
        }
        None
    }

    /// pair_value for two registers named, not operands (a ret's edx:eax): a ptemp or a call, through copies.
    pub fn pair_regs(&self, kl: usize, rl: Reg, kh: usize, rh: Reg, used: &mut Vec<(usize, Reg)>, depth: i64) -> Option<PV> {
        let dof = |k: usize, r: Reg| -> Option<usize> {
            let d = self.one_def(k, r);
            if d.is_some() || self.ins[k].mnemonic != "ret" {
                return d;
            }
            let blk: Vec<usize> = self.bl.iter().find(|b| b.contains(&k)).cloned().unwrap_or_default();
            let lo: i64 = if !blk.is_empty() { blk[0] as i64 - 1 } else { k as i64 };
            let mut q = k as i64 - 1;
            while q > lo {
                if self.regs(&self.ins[q as usize]).1.contains(r) {
                    return Some(q as usize);
                }
                q -= 1;
            }
            None
        };
        let (dl, dh) = (dof(kl, rl), dof(kh, rh));
        let (Some(dl), Some(dh)) = (dl, dh) else { return None };
        if let Some(t) = self.preg.get(&(dl, dh)) {
            return Some(PV::Ptemp(t.clone()));
        }
        let (il, ih) = (&self.ins[dl], &self.ins[dh]);
        if dl == dh && il.mnemonic == "call" && (rl, rh) == ("eax", "edx") {
            return Some(PV::Call(dl));
        }
        if il.mnemonic == "mov" && ih.mnemonic == "mov" && il.operands[1].typ == OP_REG && ih.operands[1].typ == OP_REG && depth < 4 {
            let mut u2 = vec![];
            let v = self.pair_regs(dl, full(self.rn(il.operands[1].reg)), dh, full(self.rn(ih.operands[1].reg)), &mut u2, depth + 1);
            if v.is_some() {
                used.push((dl, rl));
                used.push((dh, rh));
                used.extend(u2);
                return v;
            }
        }
        None
    }

    /// The memory load a register's value was copied from: (index, operand), through `mov r, r2` copies.
    pub fn origin(&self, k: usize, op: &Op) -> Option<(usize, Op)> {
        let (mut k, mut op) = (k, op.clone());
        for _ in 0..4 {
            if op.typ != OP_REG {
                return None;
            }
            let d = self.one_def(k, full(self.rn(op.reg)))?;
            if self.ins[d].mnemonic != "mov" || self.ins[d].operands[0].size != 4 {
                return None;
            }
            k = d;
            op = self.ins[d].operands[1].clone();
            if op.typ == OP_MEM {
                return Some((k, op));
            }
        }
        None
    }

    /// No esp change between instructions ka and kb (one block).
    pub fn esp_still(&self, ka: usize, kb: usize) -> bool {
        let (a, b) = (ka.min(kb), ka.max(kb));
        let blk: Vec<usize> = self.bl.iter().find(|x| x.contains(&a)).cloned().unwrap_or_default();
        if !blk.contains(&b) {
            return [ka, kb].iter().all(|&x| !(!self.ins[x].operands.is_empty() && self.ins[x].operands.iter().any(|o|
                o.typ == OP_MEM && o.mem.base != 0 && self.rn(o.mem.base) == "esp")));
        }
        !(a + 1..b).any(|x| {
            let i = &self.ins[x];
            matches!(i.mnemonic.as_str(), "push" | "pop" | "call") ||
                (!i.operands.is_empty() && i.operands[0].typ == OP_REG && self.rn(i.operands[0].reg) == "esp")
        })
    }

    /// cl's __int64 add / sub stored to memory -> {index of the last instruction: (op, dst, a, b)}.
    pub fn find_pairs(&mut self) -> HashMap<usize, (String, PV, PV, PV)> {
        let mut out = HashMap::new();
        let blk: HashMap<usize, usize> = self.bl.iter().enumerate().flat_map(|(n, b)| b.iter().map(move |&k| (k, n))).collect();
        let ins = self.ins.clone();
        for (kh, ih) in ins.iter().enumerate() {
            if !(ih.mnemonic == "adc" || ih.mnemonic == "sbb") || ih.operands.len() != 2 {
                continue;
            }
            if ih.operands[0].typ == OP_REG && ih.operands[1].typ == OP_REG && ih.operands[0].reg == ih.operands[1].reg {
                continue;
            }
            let mut kl = kh as i64 - 1;
            while kl >= 0 && blk.get(&(kl as usize)) == blk.get(&kh) && {
                let m = ins[kl as usize].mnemonic.as_str();
                matches!(m, "mov" | "lea" | "push" | "pop") || (m.starts_with('f') && !(m.starts_with("fcomi") || m.starts_with("fucomi")))
            } {
                kl -= 1;
            }
            let want = if ih.mnemonic == "adc" { "add" } else { "sub" };
            if kl < 0 || blk.get(&(kl as usize)) != blk.get(&kh) || ins[kl as usize].mnemonic != want || ins[kl as usize].operands.len() != 2 {
                continue;
            }
            let kl = kl as usize;
            let il = &ins[kl];
            let (lo, ho) = (&il.operands[0], &ih.operands[0]);
            let mut used = vec![];
            let Some(b) = self.pair_value(kl, &il.operands[1], kh, &ih.operands[1], &mut used, 0) else { continue };
            let mut pieces = vec![kl, kh];
            let (dst, a, kend);
            if lo.typ == OP_MEM {
                if !self.mem_pair(kl, lo, kh, ho) {
                    continue;
                }
                dst = PV::Mem(kl, lo.clone());
                a = dst.clone();
                kend = kh;
            } else {
                if ho.typ != OP_REG {
                    continue;
                }
                let (rl, rh) = (full(self.rn(lo.reg)), full(self.rn(ho.reg)));
                let av = self.pair_value(kl, lo, kh, ho, &mut used, 0);
                match &av {
                    Some(PV::Mem(..)) => {}
                    _ => continue,
                }
                a = av.unwrap();
                let rdl: Vec<usize> = self.readers(Def::at(kl, rl)).into_iter().filter(|&x| x != kh && ins[x].mnemonic != "ret").collect();
                let rdh: Vec<usize> = self.readers(Def::at(kh, rh)).into_iter().filter(|&x| ins[x].mnemonic != "ret").collect();
                if rdl.len() != 1 || rdh.len() != 1 {
                    continue;
                }
                let (sl, shh) = (&ins[rdl[0]], &ins[rdh[0]]);
                if !(sl.mnemonic == "mov" && shh.mnemonic == "mov" && sl.operands[1].typ == OP_REG && shh.operands[1].typ == OP_REG &&
                    full(self.rn(sl.operands[1].reg)) == rl && full(self.rn(shh.operands[1].reg)) == rh &&
                    self.mem_pair(rdl[0], &sl.operands[0], rdh[0], &shh.operands[0])) {
                    continue;
                }
                if blk.get(&rdl[0]) != blk.get(&kh) || blk.get(&rdh[0]) != blk.get(&kh) {
                    continue;
                }
                dst = PV::Mem(rdl[0], sl.operands[0].clone());
                kend = rdl[0].max(rdh[0]).max(kh);
                pieces.push(rdl[0]);
                pieces.push(rdh[0]);
            }
            let mut ok = true;
            for &(d, r) in &used {
                if self.readers(Def::at(d, r)).into_iter().any(|x| x != kl && x != kh) {
                    ok = false;
                }
            }
            if !ok {
                continue;
            }
            for v in [&a, &b] {
                if let PV::Call(c) = v {
                    self.call64.insert(*c);
                }
            }
            out.insert(kend, (arith(want).unwrap().to_string(), dst, a, b));
            for &p in &pieces {
                if p != kend {
                    self.skip.insert(p);
                }
            }
            for &(d, _) in &used {
                self.skip.insert(d);
            }
            self.pair_pieces.extend(pieces.iter().copied());
            self.pair_end.insert(kend);
        }
        out
    }

    /// __int64 values kept in registers, beyond find_pairs' stored results -> {k: chain} (index of the hi cmp).
    pub fn find_i64(&mut self) -> HashMap<usize, Item> {
        let ins = self.ins.clone();
        let blk: HashMap<usize, usize> = self.bl.iter().enumerate().flat_map(|(n, b)| b.iter().map(move |&k| (k, n))).collect();
        let mut preds: HashMap<usize, BTreeSet<usize>> = HashMap::new();
        for (n, ss) in &self.succ {
            for &t in ss {
                preds.entry(t).or_default().insert(*n);
            }
        }
        self.preg = IndexMap::new();
        self.st64 = HashMap::new();
        self.ret64 = HashMap::new();
        let mut items: Vec<Item> = vec![];
        let debug = std::env::var("I64_DEBUG").map_or(false, |v| !v.is_empty());
        for _round in 0..3 {
            for (kh, ih) in ins.iter().enumerate() {
                if self.pair_pieces.contains(&kh) || !(ih.mnemonic == "adc" || ih.mnemonic == "sbb") || ih.operands.len() != 2 ||
                    ih.operands[0].typ != OP_REG {
                    continue;
                }
                if ih.operands[1].typ == OP_REG && ih.operands[0].reg == ih.operands[1].reg {
                    continue;
                }
                let mut kl = kh as i64 - 1;
                while kl >= 0 && blk.get(&(kl as usize)) == blk.get(&kh) &&
                    matches!(ins[kl as usize].mnemonic.as_str(), "mov" | "lea" | "push" | "cdq") &&
                    !(!ins[kl as usize].operands.is_empty() && ins[kl as usize].operands[0].typ == OP_REG &&
                      ins[kl as usize].operands[0].reg == ih.operands[0].reg) {
                    kl -= 1;
                }
                let want = if ih.mnemonic == "adc" { "add" } else { "sub" };
                if kl < 0 || blk.get(&(kl as usize)) != blk.get(&kh) || ins[kl as usize].mnemonic != want ||
                    ins[kl as usize].operands.len() != 2 || ins[kl as usize].operands[0].typ != OP_REG {
                    continue;
                }
                let kl = kl as usize;
                let il = &ins[kl];
                let mut used = vec![];
                let b = self.pair_value(kl, &il.operands[1], kh, &ih.operands[1], &mut used, 0);
                let a = self.pair_value(kl, &il.operands[0], kh, &ih.operands[0], &mut used, 0);
                let (Some(a), Some(b)) = (a, b) else { continue };
                if matches!(a, PV::Imm(_)) {
                    continue;
                }
                if self.preg.contains_key(&(kl, kh)) {
                    continue;
                }
                let tok = self.temp("1008");
                self.preg.insert((kl, kh), tok.clone());
                items.push(Item { kind: "op", op: arith(want).unwrap().to_string(), kl, kh, tok, vals: vec![a, b], used,
                                  pieces: [kl, kh].into_iter().collect(), rl: full(self.rn(il.operands[0].reg)),
                                  rh: full(self.rn(ih.operands[0].reg)), ..Default::default() });
            }
            for (k1, i1) in ins.iter().enumerate() {
                if !(i1.mnemonic == "shld" || i1.mnemonic == "shrd") || i1.operands.len() != 3 || i1.operands[2].typ != OP_IMM ||
                    i1.operands[0].typ != OP_REG || i1.operands[1].typ != OP_REG {
                    continue;
                }
                let n_ = i1.operands[2].imm & 31;
                let (r0, r1) = (full(self.rn(i1.operands[0].reg)), full(self.rn(i1.operands[1].reg)));
                let mut k2 = k1 + 1;
                while k2 < ins.len() && blk.get(&k2) == blk.get(&k1) &&
                    !(ins[k2].mnemonic.starts_with('j') || ins[k2].mnemonic.starts_with("call")) && {
                        let (r, w) = self.regs(&ins[k2]);
                        !(r.contains(r1) || w.contains(r1))
                    } {
                    k2 += 1;
                }
                if k2 >= ins.len() || blk.get(&k2) != blk.get(&k1) {
                    continue;
                }
                let i2 = &ins[k2];
                let wants: &[&str] = if i1.mnemonic == "shld" { &["shl"] } else { &["shr", "sar"] };
                if !wants.contains(&i2.mnemonic.as_str()) || i2.operands.len() != 2 || i2.operands[0].typ != OP_REG ||
                    full(self.rn(i2.operands[0].reg)) != r1 || i2.operands[1].typ != OP_IMM || i2.operands[1].imm & 31 != n_ {
                    continue;
                }
                if self.reach_defs.get(&(k1, r1)) != self.reach_defs.get(&(k2, r1)) {
                    continue;
                }
                let mut used = vec![];
                let (v, kl, kh, rl, rh);
                if i1.mnemonic == "shld" {
                    v = self.pair_value(k1, &i1.operands[1], k1, &i1.operands[0], &mut used, 0);
                    (kl, kh, rl, rh) = (k2, k1, r1, r0);
                } else {
                    v = self.pair_value(k1, &i1.operands[0], k1, &i1.operands[1], &mut used, 0);
                    (kl, kh, rl, rh) = (k1, k2, r0, r1);
                }
                let Some(v) = v else {
                    if debug {
                        eprint!("i64: {:x} {}: no 64-bit value for the input\n", i1.address, i1.mnemonic);
                    }
                    continue;
                };
                let op = if i1.mnemonic == "shld" { "shl".to_string() } else { i2.mnemonic.clone() };
                if op == "shr" && matches!(v, PV::Sx(..)) {
                    continue;
                }
                if self.preg.contains_key(&(kl, kh)) {
                    continue;
                }
                let tok = self.temp("1008");
                self.preg.insert((kl, kh), tok.clone());
                items.push(Item { kind: "op", op, kl, kh, tok, vals: vec![v, PV::Imm(n_)], used,
                                  pieces: [k1, k2].into_iter().collect(), rl, rh, at: k1.max(k2), shift: true, ..Default::default() });
            }
            for b in self.bl.clone() {
                let bw: Vec<usize> = b.iter().copied().filter(|&k| matches!(ins[k].mnemonic.as_str(), "or" | "and" | "xor") &&
                    ins[k].operands.len() == 2 && ins[k].operands[0].typ == OP_REG && ins[k].operands[0].size == 4 &&
                    !(ins[k].operands[1].typ == OP_REG && ins[k].operands[1].reg == ins[k].operands[0].reg)).collect();
                for &ka in &bw {
                    for &kb in &bw {
                        if ka == kb || ins[ka].mnemonic != ins[kb].mnemonic {
                            continue;
                        }
                        let (lo, hi) = (&ins[ka], &ins[kb]);
                        let (rl, rh) = (full(self.rn(lo.operands[0].reg)), full(self.rn(hi.operands[0].reg)));
                        let hit = |x: &crate::image::Ins, r: Reg, not: Reg| -> bool {
                            let (rd, wr) = self.regs(x);
                            wr.contains(r) || (rd.contains(r) && r != not)
                        };
                        if rl == rh || (kb > ka && hit(hi, rl, rh)) || (ka > kb && hit(lo, rh, rl)) {
                            continue;
                        }
                        let mut used = vec![];
                        let a = self.pair_value(ka, &lo.operands[0], kb, &hi.operands[0], &mut used, 0);
                        let b_ = if a.is_some() { self.pair_value(ka, &lo.operands[1], kb, &hi.operands[1], &mut used, 0) } else { None };
                        let (Some(a), Some(b_)) = (a, b_) else { continue };
                        let rich = |v: &PV| matches!(v, PV::Ptemp(_) | PV::Call(_) | PV::Mem(..));
                        if !(rich(&a) || rich(&b_)) {
                            continue;
                        }
                        if self.preg.contains_key(&(ka, kb)) {
                            continue;
                        }
                        let tok = self.temp("1008");
                        self.preg.insert((ka, kb), tok.clone());
                        items.push(Item { kind: "op", op: lo.mnemonic.clone(), kl: ka, kh: kb, tok, vals: vec![a, b_], used,
                                          pieces: [ka, kb].into_iter().collect(), rl, rh, at: ka.max(kb), shift: true,
                                          ..Default::default() });
                    }
                }
            }
        }
        for b in self.bl.clone() {
            let st: Vec<usize> = b.iter().copied().filter(|&k| ins[k].mnemonic == "mov" && ins[k].operands.len() == 2 &&
                ins[k].operands[0].typ == OP_MEM && ins[k].operands[0].size == 4 && ins[k].operands[1].typ == OP_REG).collect();
            for &ka in &st {
                for &kb in &st {
                    if ka == kb || !self.mem_pair(ka, &ins[ka].operands[0], kb, &ins[kb].operands[0]) {
                        continue;
                    }
                    let mut used = vec![];
                    let v = self.pair_value(ka, &ins[ka].operands[1], kb, &ins[kb].operands[1], &mut used, 0);
                    let Some(v @ PV::Ptemp(_)) = v else { continue };
                    items.push(Item { kind: "st", ka, kb, vals: vec![v], used, pieces: [ka, kb].into_iter().collect(), ..Default::default() });
                }
            }
        }
        for (k, i) in ins.iter().enumerate() {
            if i.mnemonic != "ret" {
                continue;
            }
            let mut used = vec![];
            let v = self.pair_regs(k, "eax", k, "edx", &mut used, 0);
            if let Some(v @ PV::Ptemp(_)) = v {
                items.push(Item { kind: "ret", k, vals: vec![v], used, pieces: [k].into_iter().collect(), ..Default::default() });
            }
        }
        let tgt = |j: &crate::image::Ins| -> Option<i64> { j.operands.first().filter(|o| o.typ == OP_IMM).map(|o| o.imm) };
        let bl = self.bl.clone();
        for (n, b) in bl.iter().enumerate() {
            if b.len() < 2 || n + 2 >= bl.len() {
                continue;
            }
            let (k1, c1, j1) = (b[b.len() - 2], &ins[b[b.len() - 2]], &ins[b[b.len() - 1]]);
            let (b2, b3) = (&bl[n + 1], &bl[n + 2]);
            if c1.mnemonic != "cmp" || !matches!(j1.mnemonic.as_str(), "jl" | "jg" | "jb" | "ja") || b2.len() != 1 || b3.len() != 2 {
                continue;
            }
            let (j2, c3, j3) = (&ins[b2[0]], &ins[b3[0]], &ins[b3[1]]);
            let signed = j1.mnemonic == "jl" || j1.mnemonic == "jg";
            let pair: BTreeSet<&str> = [j1.mnemonic.as_str(), j2.mnemonic.as_str()].into_iter().collect();
            let wantp: BTreeSet<&str> = if signed { ["jl", "jg"].into_iter().collect() } else { ["jb", "ja"].into_iter().collect() };
            let pn1: BTreeSet<usize> = [n].into_iter().collect();
            let pn2: BTreeSet<usize> = [n + 1].into_iter().collect();
            if pair != wantp || c3.mnemonic != "cmp" || !matches!(j3.mnemonic.as_str(), "jb" | "jae" | "jbe" | "ja") ||
                preds.get(&(n + 1)).cloned().unwrap_or_default() != pn1 || preds.get(&(n + 2)).cloned().unwrap_or_default() != pn2 {
                continue;
            }
            let tl = if matches!(j1.mnemonic.as_str(), "jl" | "jb") { tgt(j1) } else { tgt(j2) };
            let tg = if matches!(j1.mnemonic.as_str(), "jg" | "ja") { tgt(j1) } else { tgt(j2) };
            let t3 = tgt(j3);
            let f3 = ins.get(b3[1] + 1).map(|x| x.address);
            let (Some(tl), Some(tg), Some(t3), Some(f3)) = (tl, tg, t3, f3) else { continue };
            let m3 = j3.mnemonic.as_str();
            if tl != (if m3 == "jb" || m3 == "jbe" { t3 } else { f3 }) || tg != (if m3 == "ja" || m3 == "jae" { t3 } else { f3 }) {
                continue;
            }
            let mut used = vec![];
            let av = self.pair_value(b3[0], &c3.operands[0], k1, &c1.operands[0], &mut used, 0);
            let bv = self.pair_value(b3[0], &c3.operands[1], k1, &c1.operands[1], &mut used, 0);
            let (Some(av), Some(bv)) = (av, bv) else { continue };
            let cc = if signed {
                match m3 { "jb" => "l", "jbe" => "le", "ja" => "g", _ => "ge" }.to_string()
            } else {
                m3[1..].to_string()
            };
            items.push(Item { kind: "cmp", k1, cc, t: t3, vals: vec![av, bv], used,
                              pieces: [k1, b[b.len() - 1], b2[0], b3[0], b3[1]].into_iter().collect(), ..Default::default() });
        }
        for it in items.iter_mut() {
            it.ok = true;
        }
        let covered = |items: &[Item], its: &[usize]| -> BTreeSet<usize> {
            let mut s = BTreeSet::new();
            for &u in its {
                s.extend(items[u].pieces.iter().copied());
                s.extend(items[u].used.iter().map(|x| x.0));
            }
            s
        };
        let mut changed = true;
        while changed {
            changed = false;
            let live: Vec<usize> = (0..items.len()).filter(|&x| items[x].ok).collect();
            let toks: BTreeSet<String> = live.iter().filter(|&&x| items[x].kind == "op").map(|&x| items[x].tok.clone()).collect();
            for &li in &live {
                let it = items[li].clone();
                let mut bad = it.vals.iter().any(|v| matches!(v, PV::Ptemp(t) if !toks.contains(t)));
                if !bad {
                    let mut mine = it.pieces.clone();
                    mine.extend(it.used.iter().map(|x| x.0));
                    bad = it.used.iter().any(|&(d, r)| self.readers(Def::at(d, r)).into_iter()
                        .any(|x| ins[x].mnemonic != "ret" && !mine.contains(&x)));
                }
                if !bad && it.kind == "op" {
                    let me = PV::Ptemp(it.tok.clone());
                    let users: Vec<usize> = live.iter().copied().filter(|&u| items[u].vals.contains(&me)).collect();
                    let cov = covered(&items, &users);
                    let rl_: BTreeSet<usize> = self.readers(Def::at(it.kl, it.rl)).into_iter().collect();
                    let rh_: BTreeSet<usize> = self.readers(Def::at(it.kh, it.rh)).into_iter().collect();
                    let rd: BTreeSet<usize> = rl_.iter().copied().filter(|&x| x != it.kh).chain(rh_.iter().copied())
                        .filter(|&x| ins[x].mnemonic != "ret" || cov.contains(&x)).collect();
                    let other: BTreeSet<usize> = rd.iter().copied().filter(|x| !cov.contains(x)).collect();
                    let em = *it.pieces.iter().max().unwrap();
                    if !other.is_empty() && (!users.is_empty() || it.shift) &&
                        other.iter().all(|&x| x > em || blk.get(&x) != blk.get(&em)) {
                        items[li].split = Some((rl_.iter().any(|x| *x != it.kh && !cov.contains(x)), rh_.iter().any(|x| !cov.contains(x))));
                        bad = false;
                    } else {
                        items[li].split = None;
                        bad = users.is_empty() || !other.is_empty();
                    }
                }
                if !bad {
                    for v in &it.vals {
                        if let PV::Call(c) = v {
                            let users: Vec<usize> = live.iter().copied().filter(|&u| items[u].vals.contains(v)).collect();
                            let cov = covered(&items, &users);
                            let rd: BTreeSet<usize> = self.readers(Def::at(*c, "eax")).into_iter()
                                .chain(self.readers(Def::at(*c, "edx"))).filter(|&x| !matches!(ins[x].mnemonic.as_str(), "ret" | "call"))
                                .collect();
                            if rd.iter().any(|x| !cov.contains(x)) {
                                bad = true;
                            }
                        }
                    }
                }
                if bad {
                    if debug {
                        eprint!("i64: drop {} at {:x}\n", it.kind, ins[*it.pieces.iter().min().unwrap()].address);
                    }
                    items[li].ok = false;
                    changed = true;
                }
            }
        }
        let mut chains = HashMap::new();
        self.split64 = HashMap::new();
        for it in items {
            if it.ok {
                if let Some((wl, wh)) = it.split {
                    let key = if it.shift { *it.pieces.iter().max().unwrap() } else { it.kh };
                    self.split64.insert(key, (it.tok.clone(), it.kl, it.rl, it.kh, it.rh, wl, wh));
                }
            }
            if !it.ok {
                if it.kind == "op" {
                    self.preg.shift_remove(&(it.kl, it.kh));
                }
                continue;
            }
            self.skip.extend(it.used.iter().map(|x| x.0));
            for v in &it.vals {
                if let PV::Call(c) = v {
                    self.call64.insert(*c);
                }
            }
            if it.kind == "op" && it.shift {
                self.pairs.insert(it.at, (it.op.clone(), PV::Ptemp(it.tok.clone()), it.vals[0].clone(), it.vals[1].clone()));
                self.skip.extend(it.pieces.iter().copied());
                self.pair_pieces.extend(it.pieces.iter().copied());
            } else if it.kind == "op" {
                self.pairs.insert(it.kh, (it.op.clone(), PV::Ptemp(it.tok.clone()), it.vals[0].clone(), it.vals[1].clone()));
                self.skip.insert(it.kl);
                self.pair_pieces.extend(it.pieces.iter().copied());
            } else if it.kind == "ret" {
                let PV::Ptemp(t) = &it.vals[0] else { unreachable!() };
                self.ret64.insert(it.k, t.clone());
            } else if it.kind == "st" {
                let (ka, kb) = (it.ka, it.kb);
                self.st64.insert(ka.max(kb), (PV::Mem(ka, ins[ka].operands[0].clone()), it.vals[0].clone()));
                self.skip.extend(it.pieces.iter().copied());
                self.pair_pieces.extend(it.pieces.iter().copied());
            } else {
                for &p in &it.pieces {
                    if p != it.k1 {
                        self.skip.insert(p);
                    }
                }
                chains.insert(it.k1, it);
            }
        }
        chains
    }

    pub fn pair_tok(&mut self, v: &PV) -> String {
        let (k, op, tag) = match v {
            PV::Ptemp(t) => return t.clone(),
            PV::Imm(x) => return format!("{}:1008", x),
            PV::Call(c) => return format!("{}:1008", self.var_written(*c, "eax")),
            PV::Mem(k, op) => (*k, op, "mem"),
            PV::Sx(k, op) => (*k, op, "sx"),
            PV::Zx(k, op) => (*k, op, "zx"),
        };
        let Some(&(esp, ebp)) = self.at.get(&k) else { raise("KeyError", k.to_string()) };
        let t = self.opnd(k, op, esp, ebp);
        let base = head(&t).to_string();
        if tag == "mem" {
            return format!("{}:1008", base);
        }
        format!("{}{}", base, if tag == "sx" { ":1004" } else { ":2004" })
    }
}

/// Python's `x >> n` for any n >= 0.
fn shr(x: i128, n: i64) -> i128 {
    if n >= 127 { if x < 0 { -1 } else { 0 } } else { x >> n }
}
