//! Lifter's stack and calling-convention helpers (tools/lift2il.py lines 3016-3435 and find_chkstk).

use crate::image::{Ins, Op, OP_IMM, OP_MEM, OP_REG};
use crate::lifter::*;
use crate::py::{head, hex, unsup};
use crate::re;
use indexmap::IndexMap;
use std::collections::{BTreeSet, HashMap};

impl Lifter {
    /// A frame over a page: `mov eax, N; call __chkstk` at entry -> (index of the call, N) or None.
    pub fn find_chkstk(&self) -> Option<(usize, i64)> {
        let ins = &self.ins;
        if ins.len() < 3 {
            return None;
        }
        let mut j = 0;
        if ins[0].mnemonic == "push" && ins[0].op_str == "ebp" && ins[1].mnemonic == "mov" && ins[1].op_str == "ebp, esp" {
            j = 2;
        }
        if j + 1 >= ins.len() {
            return None;
        }
        let (a, b) = (&ins[j], &ins[j + 1]);
        if !(a.mnemonic == "mov" && a.op_str.starts_with("eax, ") && a.operands[1].typ == OP_IMM && b.mnemonic == "call" &&
            b.operands[0].typ == OP_IMM) {
            return None;
        }
        let n = a.operands[1].imm;
        let want = format!("esp, {}", hex(n));
        if n < 0x1000 || !(j != 0 || ins.iter().any(|i| i.mnemonic == "add" && i.op_str == want)) {
            return None;
        }
        Some((j + 1, n))
    }

    /// Entry-relative offsets of the frame slots the lifted code names (`_lN` is -N).
    pub fn frame_offsets(&self) -> BTreeSet<i64> {
        let mut out = BTreeSet::new();
        for l in &self.lines {
            for m in re!(r"\b_l(\d+):").captures_iter(l) {
                if let Ok(v) = m[1].parse::<i64>() {
                    out.insert(-v);
                }
            }
        }
        out
    }

    /// After the call at k, the first `add esp, N` before a branch or ret pops exactly every argument pushed since.
    pub fn all_caller_popped(&self, k: usize, own: i64) -> bool {
        let mut pend = own;
        for q in k + 1..self.ins.len() {
            let i = &self.ins[q];
            let m = i.mnemonic.as_str();
            if m == "push" {
                pend += 4;
            } else if m == "add" && i.op_str.starts_with("esp, ") && i.operands[1].typ == OP_IMM {
                return i.operands[1].imm == pend && pend > own;
            } else if m == "ret" || m == "jmp" || m.starts_with('j') || m == "pop" || (m == "sub" && i.op_str.contains("esp")) {
                return false;
            }
        }
        false
    }

    /// `call [R+K]` where R is the vtable of the call's first stack argument, or R is ecx itself.
    pub fn com_call(&self, k: usize, op: &Op, args: &[String]) -> bool {
        let r = full(self.rn(op.mem.base));
        if r == "ecx" {
            return true;
        }
        let Some(ds) = self.reach_defs.get(&(k, r)) else { return false };
        if ds.len() != 1 || args.is_empty() {
            return false;
        }
        let Some(d) = ds.iter().next().unwrap().idx() else { return false };
        let i = &self.ins[d];
        if i.mnemonic != "mov" || i.operands[1].typ != OP_MEM || i.operands[1].mem.base == 0 || i.operands[1].mem.disp != 0 ||
            i.operands[1].mem.index != 0 {
            return false;
        }
        let b = full(self.rn(i.operands[1].mem.base));
        head(&args[0]) == self.var_read(d, b)
    }

    /// The first stack cleanup after the call at k pops exactly `own` bytes and is not the epilogue's teardown.
    pub fn own_cleanup(&mut self, k: usize, own: i64) -> bool {
        self.caller_cleans(k);
        let fa = self.frame_alloc.unwrap();
        for q in k + 1..self.ins.len() {
            let i = &self.ins[q];
            if i.mnemonic == "call" || i.mnemonic == "ret" || i.mnemonic.starts_with('j') {
                return false;
            }
            if self.eh_ins.contains(&q) {
                continue;
            }
            if i.mnemonic == "add" && i.op_str.starts_with("esp, ") && i.operands[1].typ == OP_IMM {
                if self.pro.contains(&q) && i.operands[1].imm <= fa {
                    continue;
                }
                return i.operands[1].imm == own;
            }
            if i.mnemonic == "pop" && (i.op_str == "ecx" || i.op_str == "edx") && !self.pro.contains(&q) {
                return own == 4;
            }
            if i.mnemonic == "push" || (i.mnemonic == "sub" && i.op_str.starts_with("esp, ")) {
                return false;
            }
        }
        false
    }

    /// Bytes of earlier calls' arguments still on the stack below the call at k's.
    pub fn pending_below(&self, k: usize, top: i64) -> Option<i64> {
        let n = self.bl.iter().position(|b| b[0] <= k && k <= *b.last().unwrap())
            .unwrap_or_else(|| crate::py::raise("StopIteration", ""));
        let b = &self.bl[n];
        let &(mut base, _) = self.at.get(&b[0])?;
        for &q in b {
            if q >= k {
                break;
            }
            if self.pro.contains(&q) {
                if let Some(&(e, eb)) = self.at.get(&q) {
                    base = self.stack_effect(&self.ins[q], e, eb).0;
                }
            }
        }
        Some(base - top)
    }

    /// An `add esp, N` / `pop ecx` cleanup after the call at k and before the next call, branch or ret.
    pub fn cleans_before_next_call(&mut self, k: usize) -> bool {
        self.caller_cleans(k);
        let fa = self.frame_alloc.unwrap();
        for q in k + 1..self.ins.len() {
            let i = &self.ins[q];
            if i.mnemonic == "call" || i.mnemonic == "ret" || i.mnemonic.starts_with('j') {
                return false;
            }
            if self.eh_ins.contains(&q) || (self.eh.is_some() && self.pro.contains(&q)) {
                continue;
            }
            if self.pro.contains(&q) && !(i.mnemonic == "add" && i.op_str.starts_with("esp, ") && i.operands[1].typ == OP_IMM &&
                                          i.operands[1].imm > fa) {
                continue;
            }
            if (i.mnemonic == "add" && i.op_str.starts_with("esp, ")) || (i.mnemonic == "pop" && (i.op_str == "ecx" || i.op_str == "edx")) {
                return true;
            }
        }
        false
    }

    /// Does the caller pop this call's arguments?
    pub fn caller_cleans(&mut self, k: usize) -> bool {
        let ins = self.ins.clone();
        if self.frame_alloc.is_none() {
            let mut s = 0i64;
            for (q, i) in ins.iter().enumerate() {
                if self.pro.contains(&q) && ((i.mnemonic == "sub" && i.op_str.starts_with("esp, ")) ||
                                             (i.mnemonic == "push" && matches!(i.op_str.as_str(), "ecx" | "eax" | "edx"))) {
                    s += if i.mnemonic == "sub" { i.operands[1].imm } else { 4 };
                }
            }
            if let Some((c0, c1)) = self.chkstk {
                if c0 == 3 {
                    s += c1;
                }
            }
            self.frame_alloc = Some(s);
        }
        let fa = self.frame_alloc.unwrap();
        let op = ins[k].operands.first();
        let imp = op.map_or(false, |op| op.typ == OP_MEM && op.mem.base == 0 && op.mem.index == 0);
        for j in k + 1..ins.len() {
            let i = &ins[j];
            let m = i.mnemonic.as_str();
            if imp && m == "call" {
                return false;
            }
            if self.pro.contains(&j) {
                if m == "add" && i.op_str.starts_with("esp, ") && i.operands[1].imm > fa {
                    return true;
                }
                if m == "add" && i.op_str.starts_with("esp, ") && fa != 0 && i.operands[1].imm != fa && j + 1 < ins.len() &&
                    ins[j + 1].mnemonic == "add" && ins[j + 1].op_str == format!("esp, {}", hex(fa)) {
                    return true;
                }
                continue;
            }
            if (m == "add" && i.op_str.starts_with("esp, ")) || (m == "pop" && matches!(i.op_str.as_str(), "ecx" | "edx" | "eax")) {
                return true;
            }
            if m == "ret" || m.starts_with('j') {
                return false;
            }
        }
        false
    }

    /// `sub esp, N; mov ecx, esp; push src; call C`: C copy-constructs a class argument passed by value.
    pub fn bv_ctor(&mut self, k: usize, esp: i64) -> bool {
        let ins = self.ins.clone();
        let i = &ins[k];
        if i.operands.is_empty() || i.operands[0].typ != OP_IMM {
            return false;
        }
        let Some(ds) = self.reach_defs.get(&(k, "ecx")) else { return false };
        if ds.len() != 1 {
            return false;
        }
        let Some(d) = ds.iter().next().unwrap().idx() else { return false };
        if !(self.esp_alias.contains_key(&d) && d >= 1) {
            return false;
        }
        let mut p: Option<&Ins> = None;
        let lo = (d as i64 - 5).max(-1);
        let mut q = d as i64 - 1;
        while q > lo {
            let c = &ins[q as usize];
            if c.mnemonic == "sub" && c.op_str.starts_with("esp, ") && c.operands[1].typ == OP_IMM {
                p = Some(c);
                break;
            }
            if matches!(c.mnemonic.as_str(), "push" | "pop" | "call") || c.mnemonic.starts_with('j') ||
                c.op_str.split(',').next().unwrap().contains("esp") {
                return false;
            }
            q -= 1;
        }
        let Some(p) = p else { return false };
        let (n, a) = (p.operands[1].imm, self.esp_alias[&d]);
        if !self.out_args.contains_key(&esp) || a != esp + 4 || n % 4 != 0 {
            return false;
        }
        let (src, _) = self.out_args.shift_remove(&esp).unwrap();
        let t = self.temp("1004");
        self.lines.push(format!("I {:x} OPASSIGN 0 0 | {} <- {}", i.address, t, src));
        self.out_args.insert(a, (t, n));
        self.bvctor.insert(a, (i.operands[0].imm & 0xFFFFFFFF, n));
        true
    }

    /// The call's stack arguments: the slots from esp up to where argument setup began, in address order.
    pub fn take_args(&mut self, esp: i64) -> Vec<String> {
        let (f4, _f8) = f48();
        let mut args: Vec<String> = vec![];
        let mut offs: Vec<i64> = vec![];
        if let Some(top) = self.out_top {
            let mut o = esp;
            while o < top {
                let Some((tok, n)) = self.out_args.get(&o).cloned() else {
                    let d = o - esp;
                    unsup(format!("an argument slot the code does not write (esp{}{})", if d >= 0 { "+" } else { "" }, d))
                };
                args.push(tok);
                offs.push(o);
                o += n;
            }
        }
        self.byval = vec![];
        for (q, &o) in offs.iter().enumerate() {
            if let Some(n) = self.bv_block.remove(&o) {
                self.byval.push(Byval::Bv(q, None, 0, n));
            }
            if let Some(sig) = self.bn_block.remove(&o) {
                self.byval.push(Byval::Bn(q, sig));
            }
            if let Some((cv, n)) = self.bvctor.remove(&o) {
                self.byval.push(Byval::Bc(q, cv, -n));
            }
        }
        if !self.inplace_written.is_empty() {
            let w = self.inplace_written.clone();
            let q0 = self.inplace_at.and_then(|a| offs.iter().position(|&o| o == a));
            let mut run: Vec<usize> = vec![];
            let mut q = q0;
            while let Some(qq) = q {
                if qq < offs.len() && w.contains_key(&offs[qq]) {
                    run.push(qq);
                    q = Some(qq + 1);
                } else {
                    break;
                }
            }
            let order: Vec<usize> = run.iter().map(|&q| w[&offs[q]].0).collect();
            let mut sorted = order.clone();
            sorted.sort();
            if q0.is_none() || run.len() != w.len() || order != sorted ||
                run.iter().any(|&q| self.out_args.get(&offs[q]).map_or(4, |x| x.1) != 4) ||
                run.iter().any(|&q| !matches!(w[&offs[q]].1.as_str(), "1004" | "e004") && w[&offs[q]].1 != f4) {
                unsup("an object built in the argument area of another shape");
            }
            let sig: String = run.iter().map(|&q| if w[&offs[q]].1 != "1004" { 'f' } else { 'i' }).collect();
            self.byval.push(Byval::Bi(q0.unwrap(), sig));
            for &q in &run {
                self.alias_written.remove(&offs[q]);
            }
            self.inplace_written = IndexMap::new();
            self.slot_esp = HashMap::new();
            self.inplace_at = None;
        }
        let mut i = 0;
        while i < args.len() {
            let mut j = i;
            while j < args.len() && self.alias_written.contains(&offs[j]) && args[j].ends_with(":1004") {
                j += 1;
            }
            if j - i >= 2 {
                let src: Vec<Option<(String, i64)>> = (i..j).map(|q| self.load_src.get(head(&args[q])).cloned()).collect();
                if src.iter().all(|x| x.is_some()) {
                    let src: Vec<(String, i64)> = src.into_iter().map(|x| x.unwrap()).collect();
                    let bases: BTreeSet<&String> = src.iter().map(|x| &x.0).collect();
                    if bases.len() == 1 && (0..src.len()).all(|q| src[q].1 == src[0].1 + 4 * q as i64) {
                        self.byval.push(Byval::Bv(i, Some(src[0].0.clone()), src[0].1, 4 * (j - i) as i64));
                    }
                }
            }
            i = j.max(i + 1);
        }
        if self.byval.iter().any(|b| matches!(b, Byval::Bv(_, _, _, n) if *n > 0)) {
            let sel: Vec<(usize, String, i64, i64)> = self.byval.iter().filter_map(|b| match b {
                Byval::Bv(i, Some(base), d, n) if *n > 0 => Some((*i, base.clone(), *d, *n)),
                _ => None,
            }).collect();
            for (i, b, disp, n) in sel.into_iter().rev() {
                let t = self.temp("1004");
                self.lines.push(format!("I 0 add 0 0 | {} <- {}:1004 {}:1004", t, b, disp));
                let end = (i + (n.div_euclid(4)) as usize).min(args.len());
                let st = i.min(args.len());
                args.splice(st..end.max(st), [t]);
            }
        }
        self.alias_written = BTreeSet::new();
        self.inplace_written = IndexMap::new();
        self.slot_esp = HashMap::new();
        self.inplace_at = None;
        self.out_args = IndexMap::new();
        self.out_top = None;
        args
    }

    /// Registers written by some instruction before index k.
    pub fn written_before(&self, k: usize) -> BTreeSet<Reg> {
        let mut out = BTreeSet::new();
        for j in 0..k {
            out.extend(self.acc[j].1.iter().copied());
        }
        out
    }

    /// /Od: a definition of eax at d is a return value only when nothing but jumps and the epilogue lie between it and
    /// the ret at k.
    pub fn od_tail(&self, d: usize, k: usize) -> bool {
        for q in d + 1..k {
            let i = &self.ins[q];
            if matches!(i.mnemonic.as_str(), "jmp" | "leave" | "pop" | "nop") || self.pro.contains(&q) {
                continue;
            }
            if i.mnemonic == "mov" && i.op_str == "esp, ebp" {
                continue;
            }
            return false;
        }
        true
    }

    /// used_after(None, k=k, reg=reg): is reg's value at k defined inside the function (not the caller's leftover)?
    pub fn used_after_ret(&self, k: usize, reg: Reg) -> bool {
        let Some(defs) = self.reach_defs.get(&(k, reg)) else { return false };
        let ins = &self.ins;
        let arg_only = |j: usize| -> bool {
            ins.get(j + 1).map_or(false, |nx| nx.mnemonic == "push" && nx.op_str == reg)
        };
        let zero_for_stores = |j: usize| -> bool {
            let i = &ins[j];
            if self.eh.is_none() || i.mnemonic != "xor" || i.op_str != format!("{0}, {0}", reg) {
                return false;
            }
            let suffix = format!(", {}", reg);
            ins.iter().skip(j + 1).take(7).any(|u| u.mnemonic == "mov" && u.operands[0].typ == OP_MEM && u.op_str.ends_with(&suffix))
        };
        defs.iter().any(|x| {
            let Some(x0) = x.idx() else { return false };
            !matches!(ins[x0].mnemonic.as_str(), "call" | "fnstsw" | "lahf") && !arg_only(x0) &&
                !(self.od_ret && reg == "eax" && !self.od_tail(x0, k)) && !zero_for_stores(x0) && !self.pair_pieces.contains(&x0)
        })
    }

    /// used_after(d): is the value defined at d (insn index, reg) read anywhere?
    pub fn used_after_def(&self, d: Def) -> bool {
        let root = self.find(d);
        self.reach.iter().any(|(&(_kk, rr), v)| rr == d.r && self.find(*v) == root)
    }

    /// Indices of the frame setup and the callee-saved pushes / pops around it (they leave no tuples).
    pub fn prologue(&self) -> BTreeSet<usize> {
        let ins = &self.ins;
        let n = ins.len();
        let mut out: BTreeSet<usize> = BTreeSet::new();
        let ck: i64 = self.chkstk.map_or(-1, |c| c.0 as i64);
        if self.chkstk.is_some() {
            out.insert((ck - 1) as usize);
            out.insert(ck as usize);
        }
        let first_flow = ins.iter().enumerate().position(|(k, i)| (i.mnemonic == "call" && k as i64 != ck) ||
                                                           i.mnemonic.starts_with('j') || i.mnemonic == "ret").unwrap_or(n);
        let mut restored: BTreeSet<String> = BTreeSet::new();
        for (k, i) in ins.iter().enumerate() {
            if i.mnemonic == "ret" {
                let mut j = k as i64 - 1;
                while j >= 0 && (matches!(ins[j as usize].mnemonic.as_str(), "pop" | "add" | "mov" | "leave") ||
                                 self.eh_ins.contains(&(j as usize))) {
                    if ins[j as usize].mnemonic == "pop" {
                        restored.insert(ins[j as usize].op_str.clone());
                    }
                    j -= 1;
                }
            }
        }
        out.extend(self.eh_ins.iter().copied());
        let mut frame_adds: BTreeSet<String> = BTreeSet::new();
        for (k, i) in ins.iter().enumerate() {
            if i.mnemonic == "ret" {
                let mut j = k as i64 - 1;
                while j >= 0 && matches!(ins[j as usize].mnemonic.as_str(), "pop" | "add" | "mov" | "leave") {
                    if ins[j as usize].mnemonic == "add" && ins[j as usize].op_str.starts_with("esp, ") {
                        frame_adds.insert(ins[j as usize].op_str[5..].to_string());
                    }
                    j -= 1;
                }
            }
        }
        let (mut lead, mut aligned) = (true, false);
        let mut saved: BTreeSet<String> = BTreeSet::new();
        let mut written: BTreeSet<&str> = BTreeSet::new();
        let later_pop = |k: usize, o: &str| -> Option<usize> { (k + 1..n).find(|&q| ins[q].mnemonic == "pop" && ins[q].op_str == o) };
        for k in 0..first_flow {
            let i = &ins[k];
            let (m, o) = (i.mnemonic.as_str(), i.op_str.as_str());
            if self.eh_ins.contains(&k) {
                continue;
            }
            let cs = CALLEE_SAVED.contains(&o);
            if m == "push" && cs && restored.contains(o) && ((!saved.contains(o) && !written.contains(o)) || (o == "ebp" && aligned)) {
                saved.insert(o.to_string());
                out.insert(k);
                continue;
            }
            if m == "push" && cs && !saved.contains(o) && !written.contains(o) {
                if let Some(l0) = later_pop(k, o) {
                    if !(k + 1..l0).any(|q| ins[q].mnemonic == "ret") && !self.consumed(k, l0) {
                        saved.insert(o.to_string());
                        out.insert(k);
                        out.insert(l0);
                        continue;
                    }
                }
            }
            if !i.operands.is_empty() && i.operands[0].typ == OP_REG && !matches!(m, "push" | "cmp" | "test") {
                written.insert(full(self.rn(i.operands[0].reg)));
            }
            if m == "push" && matches!(o, "ecx" | "eax" | "edx") && lead {
                out.insert(k);
            } else if m == "mov" && o == "ebp, esp" {
                out.insert(k);
            } else if m == "sub" && o.starts_with("esp, ") && (lead || (k + 1..first_flow).any(|q| ins[q].mnemonic == "push") ||
                                                              frame_adds.contains(&o[5..])) {
                out.insert(k);
            } else if m == "and" && o.starts_with("esp, ") {
                aligned = true;
                out.insert(k);
            } else {
                lead = false;
            }
        }
        for k in first_flow..n {
            let i = &ins[k];
            let o = i.op_str.as_str();
            if i.mnemonic == "push" && CALLEE_SAVED.contains(&o) && !saved.contains(o) {
                let ds = self.reach_defs.get(&(k, full(o)));
                if !ds.map_or(false, |ds| !ds.is_empty() && ds.iter().all(|d| d.is_entry())) {
                    continue;
                }
                if restored.contains(o) {
                    out.insert(k);
                    continue;
                }
                if let Some(l0) = later_pop(k, o) {
                    if !(k + 1..l0).any(|q| ins[q].mnemonic == "ret") && !self.consumed(k, l0) {
                        out.insert(k);
                        out.insert(l0);
                    }
                }
            }
        }
        let nslots = out.iter().filter(|&&q| q < first_flow && ins[q].mnemonic == "push" &&
                                       matches!(ins[q].op_str.as_str(), "ecx" | "eax" | "edx")).count();
        let ebpf = out.iter().any(|&q| ins[q].op_str == "ebp, esp");
        for (k, i) in ins.iter().enumerate() {
            if i.mnemonic != "ret" {
                continue;
            }
            let mut j = k as i64 - 1;
            let (mut movesp, mut added) = (false, false);
            let mut slots = nslots;
            while j >= 0 && slots > 0 && ins[j as usize].mnemonic == "pop" && matches!(ins[j as usize].op_str.as_str(), "ecx" | "eax" | "edx") &&
                !ebpf {
                out.insert(j as usize);
                slots -= 1;
                j -= 1;
            }
            while j >= 0 && {
                let x = &ins[j as usize];
                self.eh_ins.contains(&(j as usize)) || (x.mnemonic == "pop" && CALLEE_SAVED.contains(&x.op_str.as_str())) ||
                    x.op_str == "esp, ebp" || x.mnemonic == "leave" || (x.mnemonic == "add" && x.op_str.starts_with("esp, "))
            } {
                let ju = j as usize;
                let x = &ins[ju];
                if x.mnemonic == "add" && !self.eh_ins.contains(&ju) && (movesp || added) {
                    break;
                }
                movesp = movesp || x.op_str == "esp, ebp" || x.mnemonic == "leave";
                added = added || (x.mnemonic == "add" && !self.eh_ins.contains(&ju));
                out.insert(ju);
                j -= 1;
            }
        }
        out
    }

    /// Does code between the push at k and the pop at q take the pushed dword off the stack?
    pub fn consumed(&self, k: usize, q: usize) -> bool {
        let mut depth = 4i64;
        for j in k + 1..q {
            let i = &self.ins[j];
            if i.mnemonic == "push" {
                depth += 4;
            } else if i.mnemonic == "pop" {
                depth -= 4;
            } else if (i.mnemonic == "add" || i.mnemonic == "sub") && i.op_str.starts_with("esp, ") && i.operands[1].typ == OP_IMM {
                depth += if i.mnemonic == "sub" { i.operands[1].imm } else { -i.operands[1].imm };
            }
            if depth <= 0 {
                return true;
            }
        }
        false
    }

    pub fn stack_effect(&self, i: &Ins, esp: i64, ebp: Option<i64>) -> (i64, Option<i64>) {
        let (m, o) = (i.mnemonic.as_str(), i.op_str.as_str());
        if let Some(c) = self.chkstk {
            if i.address == self.ins[c.0].address {
                return (esp - c.1, ebp);
            }
        }
        if m == "push" {
            return (esp - 4, ebp);
        }
        if m == "pop" {
            return (esp + 4, ebp);
        }
        if m == "mov" && o == "ebp, esp" {
            return (esp, Some(esp));
        }
        if m == "sub" && o.starts_with("esp, ") {
            return (esp - i.operands[1].imm, ebp);
        }
        if m == "add" && o.starts_with("esp, ") {
            return (esp + i.operands[1].imm, ebp);
        }
        (esp, ebp)
    }
}

/// lift(img, va, size, mask): Lifter(img, va, size, mask).run().
pub fn lift(img: std::rc::Rc<crate::image::Image>, va: i64, size: i64, mask: Option<std::collections::HashSet<i64>>) -> Vec<String> {
    Lifter::init(img, va, size, mask, false).run_raw()
}
