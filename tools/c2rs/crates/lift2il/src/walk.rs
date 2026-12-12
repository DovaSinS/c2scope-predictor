//! Lifter's operands, emit, the driver (run) and the per-instruction lifts (SSE, x87, lea, block copies)
//! (tools/lift2il.py lines 722-2338).

use crate::image::{Ins, Op, OP_IMM, OP_MEM, OP_REG, REG_FS};
use crate::lifter::*;
use crate::py::{catch, head, hex, int0, int10, nn, pop, pos, raise, tail, unsup};
use crate::re;
use regex::Regex;
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

type Flags = Option<Rc<(String, String)>>;

fn fl(a: String, b: String) -> Flags {
    Some(Rc::new((a, b)))
}

fn env_is(name: &str, dflt: &str, want: &str) -> bool {
    std::env::var(name).unwrap_or_else(|_| dflt.to_string()) == want
}

fn s(x: &str) -> String {
    x.to_string()
}

impl Lifter {
    // ---- stack and operands

    /// /Od `sub esp, N; mov [ebp-A], esp` followed by an inline copy constructor whose member at +K has its own inline
    /// copy constructor: -> (end index, frame offset of the source S, signature `ii_ff`, (A, B, C)) or None.
    pub fn nested_inplace(&self, k: usize, ebp: i64) -> Option<(usize, i64, String, (i64, i64, i64))> {
        let ins = &self.ins;
        if k < 1 || ins[k - 1].mnemonic != "sub" {
            return None;
        }
        let n = int0(ins[k - 1].op_str.split(',').nth(1).unwrap_or_else(|| raise("IndexError", "list index out of range")))?;
        let t: Vec<String> = ins.iter().map(|i| format!("{} {}", i.mnemonic, i.op_str)).collect();
        let ma = re!(r"^mov dword ptr \[ebp - (0x\w+|\d+)\], esp$").captures(&t[k])?;
        let a = ma[1].to_string();
        let d = |x: &str| -> i64 { -int0(x).unwrap_or_else(|| raise("ValueError", "invalid literal for int() with base 0")) };
        let frm = |sgn: &str, v: &str| -> i64 {
            (if sgn == "+" { 1 } else { -1 }) * int0(v).unwrap_or_else(|| raise("ValueError", "invalid literal for int() with base 0"))
        };
        let rx = |p: String| Regex::new(&p).unwrap();
        let mut q = k + 1;
        let mut outer: Vec<i64> = vec![];
        let mut sv: Option<i64> = None;
        while q + 2 < t.len() {
            let m0 = rx(format!(r"^mov (\w+), dword ptr \[ebp - {}\]$", a)).captures(&t[q]).map(|c| c[1].to_string());
            let m1 = re!(r"^mov (\w+), dword ptr \[ebp ([+-]) (0x\w+|\d+)\]$").captures(&t[q + 1]);
            let (Some(m0), Some(m1)) = (m0, m1) else { break };
            let m2 = rx(format!(r"^mov dword ptr \[{}(?: \+ (0x\w+|\d+))?\], {}$", m0, &m1[1])).captures(&t[q + 2]);
            let Some(m2) = m2 else { break };
            let o = match m2.get(1) {
                Some(x) => int0(x.as_str()).unwrap_or_else(|| raise("ValueError", "invalid literal for int() with base 0")),
                None => 0,
            };
            let src = frm(&m1[2], &m1[3]);
            if sv.is_none() {
                sv = Some(src - o);
            }
            if Some(src - o) != sv || o != 4 * outer.len() as i64 {
                return None;
            }
            outer.push(o);
            q += 3;
        }
        if outer.is_empty() || q + 4 >= t.len() {
            return None;
        }
        let sv = sv.unwrap();
        let kk = 4 * outer.len() as i64;
        let ml = re!(r"^lea (\w+), \[ebp ([+-]) (0x\w+|\d+)\]$").captures(&t[q])?;
        let mb = rx(format!(r"^mov dword ptr \[ebp - (0x\w+|\d+)\], {}$", &ml[1])).captures(&t[q + 1])?;
        if frm(&ml[2], &ml[3]) != sv + kk {
            return None;
        }
        let b = mb[1].to_string();
        let mr = rx(format!(r"^mov (\w+), dword ptr \[ebp - {}\]$", a)).captures(&t[q + 2])?;
        let mk = rx(format!(r"^add {}, (0x\w+|\d+)$", &mr[1])).captures(&t[q + 3])?;
        let mc = rx(format!(r"^mov dword ptr \[ebp - (0x\w+|\d+)\], {}$", &mr[1])).captures(&t[q + 4])?;
        if int0(&mk[1]).unwrap_or_else(|| raise("ValueError", "invalid literal for int() with base 0")) != kk {
            return None;
        }
        let c = mc[1].to_string();
        q += 5;
        let mut inner = String::new();
        while q + 3 < t.len() {
            let md = rx(format!(r"^mov (\w+), dword ptr \[ebp - {}\]$", c)).captures(&t[q]).map(|x| x[1].to_string());
            let ms = rx(format!(r"^mov (\w+), dword ptr \[ebp - {}\]$", b)).captures(&t[q + 1]).map(|x| x[1].to_string());
            let (Some(md), Some(ms)) = (md, ms) else { break };
            let o = 4 * inner.len() as i64;
            let off = |r: &str| -> String {
                if o != 0 {
                    format!(r"\[{} \+ {}\]", r, if o >= 10 { hex(o) } else { o.to_string() })
                } else {
                    format!(r"\[{}\]", r)
                }
            };
            let (sm, dm) = (off(&ms), off(&md));
            if rx(format!(r"^fld dword ptr {}$", sm)).is_match(&t[q + 2]) && rx(format!(r"^fstp dword ptr {}$", dm)).is_match(&t[q + 3]) {
                inner.push('f');
            } else {
                let mv = rx(format!(r"^mov (\w+), dword ptr {}$", sm)).captures(&t[q + 2]);
                match mv {
                    Some(mv) if rx(format!(r"^mov dword ptr {}, {}$", dm, &mv[1])).is_match(&t[q + 3]) => inner.push('i'),
                    _ => return None,
                }
            }
            q += 4;
        }
        if inner.is_empty() || kk + 4 * inner.len() as i64 != n {
            return None;
        }
        Some((q, ebp + sv, format!("{}_{}", "i".repeat(outer.len()), inner), (d(&a), d(&b), d(&c))))
    }

    pub fn frame_name(&mut self, off: i64, ty: &str) -> String {
        let (f4, _f8) = f48();
        if off >= 4 {
            self.args_read.insert(off);
            if self.arg_types.get(&off).map(|x| x.as_str()) == Some("1004") && ty == f4 {
                self.arg_types.insert(off, ty.to_string());
            }
            self.arg_types.entry(off).or_insert_with(|| ty.to_string());
            return format!("_a{}:{}", off, ty);
        }
        if ty == "1008" || ty == "2008" {
            self.aggregates.insert((off, 8));
        }
        format!("_l{}:{}", -off, ty)
    }

    /// An operand token of instruction k (esp: the delta from the entry before k; ebp: its delta when set).
    pub fn opnd(&mut self, k: usize, op: &Op, esp: i64, ebp: Option<i64>) -> String {
        let (f4, f8) = f48();
        let ins = self.ins.clone();
        let i = &ins[k];
        if op.typ == OP_REG {
            let n = self.rn(op.reg);
            if n.starts_with("xmm") {
                return format!("{}:{}", self.var_read(k, n), self.sse_ty(i));
            }
            return format!("{}:{}", self.var_read(k, full(n)), if op.size == 4 { "1004" } else { mty(op.size) });
        }
        if op.typ == OP_IMM {
            let v = op.imm & 0xFFFFFFFF;
            let off = i.address + i.size - 4 - self.va;
            if op.size == 4 && i.imm_size == 4 && match &self.mask {
                Some(m) => m.contains(&off),
                None => self.img.reloc_at(i.address + i.size - 4),
            } {
                return format!("?ga_{:08x}@@3HA:1004", v);
            }
            let v = if v & 0x80000000 != 0 { v - (1i64 << 32) } else { v };
            return format!("{}:1004", v);
        }
        let m = &op.mem;
        let mut ty = mty(op.size);
        let mn = i.mnemonic.as_str();
        if mn.starts_with('f') && !(mn.starts_with("fi") || mn.starts_with("fnst") || mn.starts_with("fstsw")) {
            ty = if op.size == 8 { f8 } else { f4 };
        } else if self.is_sse(i) && mn != "cvtsi2ss" && mn != "cvtsi2sd" {
            ty = if op.size == 8 { "e008" } else { "e004" };
        }
        let base = self.rno(m.base);
        let idx = self.rno(m.index);
        if m.segment == REG_FS {
            unsup("fs: segment (EH frame / TLS)");
        }
        if let (Some(b), None) = (base, idx) {
            if !self.tls_base.is_empty() {
                if let Some(ds) = self.reach_defs.get(&(k, full(b))) {
                    if !ds.is_empty() && ds.iter().all(|d| d.idx().map_or(false, |x| self.tls_base.contains(&x))) {
                        return format!("?gt_{:x}@@3HA:{}", m.disp & 0xFFFFFFFF, ty);
                    }
                }
            }
        }
        if let (Some(b), None) = (base, idx) {
            if b != "esp" && b != "ebp" {
                let one = self.reach_defs.get(&(k, full(b))).filter(|ds| ds.len() == 1).map(|ds| *ds.iter().next().unwrap());
                if let Some(d) = one.and_then(|d| d.idx()) {
                    if let Some(&ea) = self.esp_alias.get(&d) {
                        self.alias_written.insert(ea + m.disp);
                        if self.inplace_alias.contains(&d) && k > d {
                            let n = self.inplace_written.len();
                            self.inplace_written.entry(ea + m.disp).or_insert((n, ty.to_string()));
                        }
                        return self.frame_name(ea + m.disp, ty);
                    }
                }
            }
        }
        if base == Some("esp") && idx.is_none() {
            return self.frame_name(esp + m.disp, ty);
        }
        if base == Some("ebp") && idx.is_none() && ebp.is_some() {
            return self.frame_name(ebp.unwrap() + m.disp, ty);
        }
        if base.is_none() && idx.is_none() {
            return format!("?g_{:08x}@@3HA:{}", m.disp & 0xFFFFFFFF, ty);
        }
        if let Some(ix) = idx {
            if base == Some("esp") || (base == Some("ebp") && ebp.is_some()) {
                let o = (if base == Some("esp") { esp } else { ebp.unwrap() }) + m.disp;
                if o >= 0 {
                    unsup("an indexed argument");
                }
                let t = self.temp("1004");
                let fname = self.frame_name(o, "1004");
                self.emit(k, "OPASSIGN", vec![t.clone()], vec![fname], "s0=&");
                self.indexed.entry(o).or_insert(m.scale as i64);
                return format!("[{}+{}:1004{}]:{}", t, self.var_read(k, full(ix)),
                               if m.scale > 1 { format!("*{}", m.scale) } else { String::new() }, ty);
            }
        }
        let mut terms: Vec<String> = vec![];
        if let Some(b) = base {
            terms.push(format!("{}:1004", self.var_read(k, full(b))));
        }
        if let Some(ix) = idx {
            terms.push(format!("{}:1004{}", self.var_read(k, full(ix)), if m.scale > 1 { format!("*{}", m.scale) } else { String::new() }));
        }
        if m.disp != 0 {
            let v = m.disp & 0xFFFFFFFF;
            if self.disp_reloc(i) {
                let b = self.disp_relocs().into_iter().filter(|&x| v - 12 <= x && x <= v).min().unwrap_or(v);
                terms.push(format!("?ga_{:08x}@@3HA:1004", b));
                if v != b {
                    terms.push(format!("{}", v - b));
                }
            } else {
                terms.push(format!("{}", m.disp));
            }
        }
        format!("[{}]:{}", if terms.is_empty() { "0".to_string() } else { terms.join("+") }, ty)
    }

    pub fn is_sse(&self, i: &Ins) -> bool {
        let m = i.mnemonic.as_str();
        sse_op(m).is_some() || sse_move(m).is_some() || matches!(m, "comiss" | "ucomiss" | "comisd" | "ucomisd" | "xorps" | "xorpd" |
            "cvtsi2ss" | "cvtsi2sd" | "cvttss2si" | "cvttsd2si" | "cvtss2sd" | "cvtsd2ss" | "cvtss2si" | "maxss" | "minss")
    }

    pub fn sse_ty(&self, i: &Ins) -> &'static str {
        let m = i.mnemonic.as_str();
        if m.ends_with("sd") || m.ends_with("pd") || m == "cvtsi2sd" || m == "cvtss2sd" { "e008" } else { "e004" }
    }

    pub fn dst(&mut self, k: usize, op: &Op, esp: i64, ebp: Option<i64>) -> String {
        if op.typ == OP_REG {
            let n = self.rn(op.reg);
            if n.starts_with("xmm") {
                let i = &self.ins.clone()[k];
                return format!("{}:{}", self.var_written(k, n), self.sse_ty(i));
            }
            return format!("{}:{}", self.var_written(k, full(n)), if op.size == 4 { "1004" } else { mty(op.size) });
        }
        self.opnd(k, op, esp, ebp)
    }

    pub fn temp(&mut self, ty: &str) -> String {
        self.ntemp += 1;
        format!("t{}:{}", self.ntemp, ty)
    }

    pub fn emit(&mut self, k: usize, op: &str, dsts: Vec<String>, srcs: Vec<String>, notes: &str) {
        let (f4, f8) = f48();
        let a = self.ins[k].address;
        let mut srcs = srcs;
        if op == "OPASSIGN" && notes.contains("s0=&") && dsts.len() == 1 && !srcs.is_empty() {
            if let Some(mf) = re!(r"^_l(\d+):").captures(&srcs[0]) {
                self.frame_addr.insert(head(&dsts[0]).to_string(), -nn(int10(&mf[1])));
            }
        }
        if op == "OPASSIGN" && dsts.len() == 1 && srcs.len() == 1 {
            let ml = re!(r"^\[(\w+):1004(?:\+(-?\d+))?\]:1004$").captures(&srcs[0]);
            let dn = head(&dsts[0]).to_string();
            let tn = re!(r"^t\d+$").is_match(&dn);
            if let (Some(ml), true) = (&ml, tn) {
                self.load_src.insert(dn, (ml[1].to_string(), ml.get(2).map(|x| nn(int10(x.as_str()))).unwrap_or(0)));
            } else if tn {
                self.load_src.remove(&dn);
            }
        }
        if !srcs.is_empty() && dsts.iter().chain(srcs.iter()).any(|t| t.starts_with('[')) {
            let mut inner: Vec<String> = vec![];
            for t in dsts.iter().chain(srcs.iter()) {
                if t.starts_with('[') {
                    let pre = t.split(']').next().unwrap();
                    for c in re!(r"([A-Za-z_?$@][\w?$@]*):[0-9a-f]+").captures_iter(pre) {
                        inner.push(c[1].to_string());
                    }
                }
            }
            if inner.iter().any(|n| n == head(srcs.last().unwrap())) {
                srcs.extend(inner.iter().map(|n| format!("{}:1004", n)));
            }
        }
        if !self.out_args.is_empty() {
            let toks: Vec<String> = srcs.iter().cloned().chain(dsts.iter().filter(|x| x.starts_with('[')).cloned()).collect();
            for t in &toks {
                for mm in re!(r"_l(\d+):").captures_iter(t) {
                    let o = -nn(int10(&mm[1]));
                    if let Some((tok, _n)) = self.out_args.shift_remove(&o) {
                        let ty = match tok.rsplit_once(':') {
                            Some(x) => x.1.to_string(),
                            None => raise("IndexError", "list index out of range"),
                        };
                        self.lines.push(format!("I {:x} OPASSIGN 0 0 | _l{}:{} <- {}", a, -o, ty, tok));
                    }
                }
            }
        }
        if op == "OPASSIGN" && !dsts.is_empty() && !srcs.is_empty() {
            let dn = head(&dsts[0]).to_string();
            let mc = re!(r"^(-?\d+):").captures(&srcs[0]);
            let prev: Option<Option<i64>> = self.consts.get(&dn).copied();
            let val = if let Some(mc) = mc {
                Some(nn(int10(&mc[1])))
            } else if re!(r"^t\d+:").is_match(&srcs[0]) {
                self.consts.get(head(&srcs[0])).copied().flatten()
            } else {
                None
            };
            self.consts.insert(dn, if prev.is_none() || prev == Some(val) { val } else { None });
        } else if !dsts.is_empty() {
            for d in &dsts {
                self.consts.insert(head(d).to_string(), None);
            }
        }
        if let Some(eh) = &self.eh {
            if op == "OPASSIGN" && !dsts.is_empty() && !srcs.is_empty() && dsts[0].starts_with(&format!("_l{}:", -eh.state)) {
                let mc = re!(r"^(-?\d+):").captures(&srcs[0]);
                let v = match mc {
                    Some(mc) => Some(nn(int10(&mc[1]))),
                    None => self.consts.get(head(&srcs[0])).copied().flatten(),
                };
                let Some(mut v) = v else { unsup("EH: a state stored from a non-constant") };
                if dsts[0].ends_with(":2001") || dsts[0].ends_with(":2002") {
                    if v == 0xff || v == 0xffff {
                        v = -1;
                    }
                }
                self.lines.push(format!("I {:x} OPEHSTATE 0 0 | <- {}:1004", a, v));
                return;
            }
        }
        if let Some(eh) = &self.eh {
            if op == "OPASSIGN" && !dsts.is_empty() && !srcs.is_empty() {
                if let Some(m) = re!(r"^_l(\d+):").captures(&dsts[0]) {
                    let o = -nn(int10(&m[1]));
                    if eh.states.iter().any(|st| st.off == Some(o) && matches!(st.kind, "slot" | "delete" | "pdelete")) {
                        self.eh_slot_vals.entry(o).or_default().push(srcs[0].clone());
                        return;
                    }
                }
                if let Some(ma) = re!(r"^_a(\d+):").captures(&dsts[0]) {
                    let o = nn(int10(&ma[1]));
                    if eh.states.iter().any(|st| st.off2 == Some(o)) {
                        return;
                    }
                }
            }
        }
        if op == "OPASSIGN" && self.out_top.is_some() && !dsts.is_empty() && !srcs.is_empty() {
            if let Some(m) = re!(r"^_l(\d+):([0-9a-f]+)$").captures(&dsts[0]) {
                let o = -nn(int10(&m[1]));
                if o < self.out_top.unwrap() {
                    let ty = m[2].to_string();
                    let mut v = srcs[0].clone();
                    let vt = tail(&v).to_string();
                    if (ty == f4 || ty == f8) && (vt == f4 || vt == f8) && vt != ty {
                        let t = format!("{}:{}", head(&self.temp(&ty)), ty);
                        self.lines.push(format!("I {:x} OPASSIGN 0 0 | {} <- {}", a, t, v));
                        v = t;
                    }
                    let n = if ty == "1008" || ty == f8 || ty == "e008" { 8 } else { 4 };
                    self.out_args.insert(o, (v, n));
                    return;
                }
            }
        }
        self.lines.push(format!("I {:x} {} 0 0 | {} <- {}{}", a, op, dsts.join(" "), srcs.join(" "),
                                if notes.is_empty() { String::new() } else { format!(" ; {}", notes) }));
    }

    // ---- the driver
    pub fn run_raw(&mut self) -> Vec<String> {
        let (f4, f8) = f48();
        self.blocks();
        self.chkstk = self.find_chkstk();
        self.webs();
        let pro = self.prologue();
        self.pro = pro.clone();
        self.find_tls();
        self.divs = self.find_divs();
        self.strlens = self.find_strlens();
        self.pair_end = BTreeSet::new();
        self.pair_pieces = BTreeSet::new();
        self.call64 = BTreeSet::new();
        self.at = HashMap::new();
        self.pairs = self.find_pairs();
        self.chains64 = self.find_i64();
        let ins = self.ins.clone();
        self.this_used = self.reach_defs.iter().any(|(&(k, r), ds)| {
            r == "ecx" && ds.contains(&Def::entry("ecx")) && ins[k].mnemonic != "call" && !self.is_tailjmp(&ins[k]) &&
                !pro.contains(&k)
        });
        self.fpu_at = HashMap::new();
        self.fpu_pend = Default::default();
        self.fn_value = (0..ins.len()).filter(|&k| ins[k].mnemonic == "ret").any(|k| self.used_after_ret(k, "eax"));
        if self.fn_value && ins.iter().enumerate().any(|(k, i)| i.mnemonic == "ret" &&
            self.reach_defs.get(&(k, "eax")).map_or(false, |ds| ds.iter().any(|d| d.idx().is_none()))) {
            self.fn_value = false;
        }
        if self.fn_value && ins.iter().enumerate().any(|(k, i)| i.mnemonic == "ret" && !self.ret64.contains_key(&k) &&
            self.reach_defs.get(&(k, "eax")).map_or(false, |ds| !ds.is_empty() &&
                ds.iter().any(|d| d.idx().map_or(false, |x| self.pair_pieces.contains(&x))))) {
            self.fn_value = false;
        }
        if self.fn_value && self.ret64.is_empty() {
            let ax_only = |ds: Option<&Defs>| -> bool {
                match ds {
                    None => false,
                    Some(ds) => !ds.is_empty() && ds.iter().all(|d| d.idx().map_or(false, |x| {
                        let i = &ins[x];
                        i.mnemonic == "mov" && !i.operands.is_empty() && i.operands[0].typ == OP_REG &&
                            self.img.reg_name(i.operands[0].reg) == "ax"
                    })),
                }
            };
            let rets: Vec<Option<&Defs>> = (0..ins.len()).filter(|&k| ins[k].mnemonic == "ret")
                .map(|k| self.reach_defs.get(&(k, "eax"))).collect();
            if !rets.is_empty() && rets.iter().all(|ds| ax_only(*ds)) {
                self.fn_value = false;
            }
        }
        if !self.ret64.is_empty() {
            self.fn_value = true;
        }
        let mut esp: i64 = 0;
        let mut ebp: Option<i64> = None;
        let mut flags: Flags = None;
        self.carry = None;
        self.bform = HashMap::new();
        let succ_all: BTreeSet<usize> = self.succ.values().flatten().copied().collect();
        let labels: BTreeSet<i64> = self.bl.iter().enumerate().filter(|(n, _)| *n != 0 && succ_all.contains(n))
            .map(|(_, b)| ins[b[0]].address).collect();
        let mut depth: HashMap<i64, i64> = HashMap::new();
        depth.insert(ins[0].address, 0);
        let bl = self.bl.clone();
        for (bn, b) in bl.iter().enumerate() {
            let a0 = ins[b[0]].address;
            if self.resumes.contains(&a0) && !depth.contains_key(&a0) {
                esp = self.try_esp.unwrap_or(esp);
                self.lines.push(format!("I {:x} OPEHRESUME 0 0 | <-", a0));
            }
            if let Some(&d) = depth.get(&a0) {
                esp = d;
            }
            if self.fpu_at.contains_key(&a0) {
                let prev = if bn > 0 { Some(&ins[*bl[bn - 1].last().unwrap()]) } else { None };
                let falls = prev.map_or(false, |p| p.mnemonic != "ret" && p.mnemonic != "jmp");
                let fall = if falls { Some(self.fpu.clone()) } else { None };
                self.fpu = self.fpu_merge(a0, fall, b[0]);
            }
            if labels.contains(&a0) {
                self.lines.push(format!("L {:x}", a0));
            }
            for &k in b {
                let r = catch(|| {
                    let i = &ins[k];
                    let m = i.mnemonic.as_str();
                    let ops = &i.operands;
                    self.at.insert(k, (esp, ebp));
                    if pro.contains(&k) {
                        let (e, b2) = self.stack_effect(i, esp, ebp);
                        esp = e;
                        ebp = b2;
                        return;
                    }
                    if let Some((op, dv, av, bv)) = self.pairs.get(&k).cloned() {
                        let (d, a, b2) = (self.pair_tok(&dv), self.pair_tok(&av), self.pair_tok(&bv));
                        self.emit(k, &op, vec![d], vec![a, b2], "");
                        flags = None;
                        self.carry = None;
                        if let Some((tok, kl_, rl_, kh_, rh_, wl, wh)) = self.split64.get(&k).cloned() {
                            if wl {
                                let d = format!("{}:1004", self.var_written(kl_, rl_));
                                self.emit(k, "OPASSIGN", vec![d], vec![tok.clone()], "");
                            }
                            if wh {
                                let t2 = self.temp("1008");
                                self.emit(k, "sar", vec![t2.clone()], vec![tok.clone(), s("32:1004")], "");
                                let d = format!("{}:1004", self.var_written(kh_, rh_));
                                self.emit(k, "OPASSIGN", vec![d], vec![t2], "");
                            }
                        }
                        if self.skip.contains(&k) || matches!(m, "adc" | "sbb" | "mov") {
                            return;
                        }
                    }
                    if let Some((dv, vv)) = self.st64.get(&k).cloned() {
                        let (d, v) = (self.pair_tok(&dv), self.pair_tok(&vv));
                        self.emit(k, "OPASSIGN", vec![d], vec![v], "");
                        return;
                    }
                    if let Some(ch) = self.chains64.get(&k).cloned() {
                        for q in &ch.pieces {
                            self.at.entry(*q).or_insert((esp, ebp));
                        }
                        let t = self.temp("9000");
                        let (va, vb) = (self.pair_tok(&ch.vals[0]), self.pair_tok(&ch.vals[1]));
                        self.emit(k, "OPCMP", vec![t.clone()], vec![va, vb], "");
                        self.emit(k, "OPBRANCH", vec![], vec![s("s0:0"), t, s("->")], &format!("cc={} s0=L{:x}", ch.cc, ch.t));
                        depth.entry(ch.t).or_insert(esp);
                        let f = self.fpu.clone();
                        self.fpu_at.entry(ch.t).or_insert(f);
                        let p = self.lines.len() - 2;
                        self.fpu_branch(ch.t, p);
                        flags = None;
                        self.carry = None;
                        return;
                    }
                    if self.skip.contains(&k) {
                        if let Some(de) = self.div_end.get(&k) {
                            flags = fl(de.clone(), s("0:1004"));
                        }
                        return;
                    }
                    if let Some(&(kl, p)) = self.strlens.get(&k) {
                        let t = self.temp("1004");
                        let src = format!("{}:1004", self.var_read(kl, p));
                        self.emit(k, "OPARG", vec![t.clone()], vec![src], "");
                        let d = format!("{}:1004", self.var_written(k, p));
                        self.emit(k, "OPCALL", vec![d.clone()], vec![s("?__lift_strlen@@YAXXZ:1004"), t], "s0=?__lift_strlen@@YAXXZ");
                        flags = fl(d, s("0:1004"));
                        return;
                    }
                    if let Some((xop, dvs, sg, kend, dreg)) = self.divs.get(&k).cloned() {
                        let ty = if sg { "1004" } else { "2004" };
                        let x = format!("{}:{}", head(&self.opnd(k, &xop, esp, ebp)), ty);
                        let d = format!("{}:{}", self.var_written(kend, dreg), ty);
                        self.emit(k, "OPDIV", vec![d], vec![x, format!("{}:{}", dvs, ty)], "");
                        flags = None;
                        if kend > k && matches!(ins[kend].mnemonic.as_str(), "add" | "sub" | "sar" | "shr") {
                            let v = format!("{}:{}", self.var_written(kend, dreg), ty);
                            self.div_end.insert(kend, v);
                        }
                        return;
                    }
                    if let Some(eh) = &self.eh {
                        if m == "mov" && ops[0].typ == OP_MEM && ops[1].typ == OP_IMM {
                            let mm = &ops[0].mem;
                            let br = self.rno(mm.base);
                            let fo = if br == Some("esp") { Some(esp + mm.disp) } else if br == Some("ebp") && ebp.is_some() {
                                Some(ebp.unwrap() + mm.disp)
                            } else {
                                None
                            };
                            if fo == Some(eh.state) && mm.index == 0 {
                                if self.try_esp.is_none() {
                                    self.try_esp = Some(esp);
                                }
                                let v = ops[1].imm & 0xFFFFFFFF;
                                let mut v = if v & 0x80000000 != 0 { v - (1i64 << 32) } else { v };
                                if ops[0].size == 1 && v == 0xff {
                                    v = -1;
                                }
                                self.lines.push(format!("I {:x} OPEHSTATE 0 0 | <- {}:1004", i.address, v));
                                return;
                            }
                        }
                    }
                    let swk = self.switches.iter().find(|(_, x)| i.address == x.cmp || i.address == x.ja || Some(i.address) == x.movzx)
                        .map(|(a, _)| *a);
                    if let Some(swa) = swk {
                        let sw = self.switches[&swa].clone();
                        if i.address == sw.ja {
                            depth.entry(sw.default).or_insert(esp);
                            let f = self.fpu.clone();
                            self.fpu_at.entry(sw.default).or_insert(f);
                        }
                        if i.address == sw.cmp {
                            let tok = format!("{}:1004", self.var_read_opt(k, sw.idx));
                            self.switches.get_mut(&swa).unwrap().idxtok = Some(tok);
                        }
                        return;
                    }
                    if let Some(sw) = self.switches.get(&i.address).cloned() {
                        let cases = sw.cases.iter().map(|(v, t)| format!("{}:L{:x}", v, t)).collect::<Vec<_>>().join(",");
                        let idx = if sw.off == 0 { sw.idxtok.clone() } else { None };
                        let src = match idx {
                            Some(x) if !x.is_empty() => x,
                            _ => format!("{}:1004", self.var_read_opt(k, sw.idx)),
                        };
                        self.emit(k, "OPSWITCH", vec![], vec![src], &format!("sw={} def=L{:x}", cases, sw.default));
                        for (_v, t) in &sw.cases {
                            depth.entry(*t).or_insert(esp);
                            let f = self.fpu.clone();
                            self.fpu_at.entry(*t).or_insert(f);
                        }
                        return;
                    }
                    if m == "push" {
                        if self.out_top.is_none() {
                            self.out_top = Some(esp);
                        }
                        let t = self.opnd(k, &ops[0], esp, ebp);
                        self.out_args.insert(esp - 4, (t, 4));
                        esp -= 4;
                    } else if m == "pop" {
                        esp += 4;
                    } else if (m == "add" || m == "sub") && ops[0].typ == OP_REG && self.rn(ops[0].reg) == "esp" {
                        if m == "sub" && self.out_top.is_none() {
                            self.out_top = Some(esp);
                        }
                        esp += if m == "add" { ops[1].imm } else { -ops[1].imm };
                    } else if m == "lahf" && self.fcmp.is_some() {
                    } else if m == "call" && !self.fpu.is_empty() && self.out_args.is_empty() && ops[0].typ == OP_IMM &&
                        self.crt_math(ops[0].imm & 0xFFFFFFFF).is_some() {
                        let (name, n) = self.crt_math(ops[0].imm & 0xFFFFFFFF).unwrap();
                        if (self.fpu.len() as i64) < n {
                            unsup("x87 stack underflow (a value from the caller or a call)");
                        }
                        // fpu[-n:] (n == 0: the whole list)
                        let cut = if n == 0 { 0 } else { (self.fpu.len() as i64 - n).max(0) as usize };
                        let argv: Vec<String> = self.fpu.split_off(cut);
                        let f = format!("?__lift_{}@@YAXXZ", name);
                        let t = self.temp(f8);
                        let mut sv = vec![format!("{}:1004", f)];
                        sv.extend(argv);
                        self.emit(k, "OPCALL", vec![t.clone()], sv, &format!("s0={}", f));
                        self.fpu.push(t);
                        flags = None;
                    } else if m == "call" && !self.fpu.is_empty() && self.out_args.is_empty() && ops[0].typ == OP_IMM {
                        let t = format!("{}:1004", self.var_written(k, "eax"));
                        let v = pop(&mut self.fpu);
                        self.emit(k, "OPASSIGN", vec![t], vec![v], "");
                        flags = None;
                    } else if m == "call" && self.bv_ctor(k, esp) {
                        esp += 4;
                        return;
                    } else if m == "call" {
                        let mut top = self.out_top;
                        let mut nx_: Option<&Ins> = None;
                        for q_ in k + 1..(k + 6).min(ins.len()) {
                            let j_ = &ins[q_];
                            if j_.mnemonic == "add" && j_.op_str.starts_with("esp, ") {
                                nx_ = Some(j_);
                                break;
                            }
                            if matches!(j_.mnemonic.as_str(), "call" | "push" | "pop" | "ret" | "sub") || j_.mnemonic.starts_with('j') ||
                                j_.op_str.contains("esp") {
                                break;
                            }
                        }
                        let mut keep_: Option<(indexmap::IndexMap<i64, (String, i64)>, Option<i64>)> = None;
                        if let (Some(tp), Some(nx)) = (top, nx_) {
                            if nx.mnemonic == "add" && nx.op_str.starts_with("esp, ") && nx.operands[1].typ == OP_IMM &&
                                0 < nx.operands[1].imm && nx.operands[1].imm < tp - esp && nx.operands[1].imm % 4 == 0 &&
                                self.out_args.contains_key(&(esp + nx.operands[1].imm)) {
                                let cut_ = esp + nx.operands[1].imm;
                                keep_ = Some((self.out_args.iter().filter(|(o, _)| **o >= cut_).map(|(o, v)| (*o, v.clone())).collect(), top));
                                self.out_args = self.out_args.iter().filter(|(o, _)| **o < cut_).map(|(o, v)| (*o, v.clone())).collect();
                                self.out_top = Some(cut_);
                                top = Some(cut_);
                            }
                        }
                        let mut args = self.take_args(esp);
                        if let Some((oa, ot)) = keep_.clone() {
                            self.out_args = oa;
                            self.out_top = ot;
                        }
                        let nxt = ins.get(k + 1);
                        let mut caller_pops = nxt.map_or(false, |n| (n.mnemonic == "add" && n.op_str.starts_with("esp, ")) ||
                            (n.mnemonic == "pop" && (n.op_str == "ecx" || n.op_str == "edx")));
                        if !caller_pops && top.is_some() && !self.od_ret && self.cleans_before_next_call(k) {
                            caller_pops = true;
                        }
                        if !caller_pops && !args.is_empty() && !self.od_ret && self.all_caller_popped(k, 4 * args.len() as i64) {
                            caller_pops = true;
                        }
                        let esp_after = if top.is_some() && !caller_pops { top.unwrap() } else { esp };
                        let mut thiscall = self.thiscall(k, Some(esp), top);
                        let empty = Defs::new();
                        let ds_ = self.reach_defs.get(&(k, "ecx")).cloned().unwrap_or(empty);
                        let pushed = ds_.iter().any(|d| d.idx().map_or(false, |x| (x + 1..k).any(|q| ins[q].mnemonic == "push" && ins[q].op_str == "ecx")));
                        if thiscall && !args.is_empty() && (ds_.iter().all(|d| d.is_entry()) || pushed || ds_.iter().all(|d| d.idx().map_or(false, |x|
                            ins[x].mnemonic == "mov" && ins[x].operands[1].typ == OP_IMM))) && self.cleans_before_next_call(k) {
                            thiscall = false;
                        }
                        if thiscall && !args.is_empty() && !self.od_ret && self.all_caller_popped(k, 4 * args.len() as i64) {
                            thiscall = false;
                        }
                        if thiscall && ops[0].typ == OP_REG && self.rn(ops[0].reg) == "ecx" {
                            thiscall = false;
                        }
                        if thiscall && ops[0].typ == OP_MEM && ops[0].mem.base != 0 && self.com_call(k, &ops[0], &args) {
                            thiscall = false;
                        }
                        if thiscall && !args.is_empty() && !self.od_ret && top.is_some() {
                            let pb = self.pending_below(k, top.unwrap()).unwrap_or(0);
                            if self.own_cleanup(k, 4 * args.len() as i64 + pb) {
                                thiscall = false;
                            }
                        }
                        if thiscall && self.od_ret && !args.is_empty() && caller_pops {
                            thiscall = false;
                        }
                        if thiscall {
                            args.insert(0, format!("{}:1004", self.var_read(k, "ecx")));
                        }
                        let mut toks = vec![];
                        for x in &args {
                            let t = self.temp("1004");
                            self.emit(k, "OPARG", vec![t.clone()], vec![x.clone()], "");
                            toks.push(t);
                        }
                        let tgt = &ops[0];
                        let (callee, mut note) = if tgt.typ == OP_IMM {
                            let f = format!("?FUN_{:08x}@@YAXXZ", tgt.imm & 0xFFFFFFFF);
                            (format!("{}:1004", f), format!("s0={}", f))
                        } else {
                            (self.opnd(k, tgt, esp, ebp), String::new())
                        };
                        if k == ins.len() - 1 || (k + 1..ins.len()).all(|q| matches!(ins[q].mnemonic.as_str(), "int3" | "nop") ||
                                                                        ins[q].mnemonic.starts_with("npad")) {
                            note = format!("{} noreturn=1", note).trim().to_string();
                        }
                        if !self.byval.is_empty() {
                            let sh = if thiscall { 1 } else { 0 };
                            let parts: Vec<String> = self.byval.iter().map(|b| match b {
                                Byval::Bi(i, d) => format!("bi{}={}", i + sh, d),
                                Byval::Bn(i, d) => format!("bn{}={}", i + sh, d),
                                Byval::Bv(i, _b, _d, n) if *n > 0 => format!("bv{}={}", i + sh, n),
                                Byval::Bv(i, _b, d, n) => format!("bc{}={}.{:x}", i + sh, -n, d),
                                Byval::Bc(i, cv, n) => format!("bc{}={}.{}", i + sh, -n, pyx(*cv)),
                            }).collect();
                            note = format!("{} {}", note, parts.join(" ")).trim().to_string();
                        }
                        if keep_.is_some() {
                            note = format!("{} nested=1", note).trim().to_string();
                        }
                        if thiscall {
                            note = format!("{} thiscall=1", note).trim().to_string();
                        } else if !args.is_empty() && !self.caller_cleans(k) {
                            note = format!("{} stdcall=1", note).trim().to_string();
                        }
                        let mut sv = vec![callee];
                        sv.extend(toks);
                        if self.st0_after(k) {
                            let ty = if self.x87_tail(k + 1) && self.float_fn() { f4 } else { f8 };
                            let t = self.temp(ty);
                            self.emit(k, "OPCALL", vec![t.clone()], sv, &note);
                            self.fpu.push(t);
                            flags = None;
                            esp = esp_after;
                            return;
                        }
                        let used = self.used_after_def(Def::at(k, "eax"));
                        let mut d = if used { vec![format!("{}:1004", self.var_written(k, "eax"))] } else { vec![] };
                        if self.call64.contains(&k) {
                            d = vec![format!("{}:1008", self.var_written(k, "eax"))];
                        }
                        self.emit(k, "OPCALL", d, sv, &note);
                        esp = esp_after;
                        flags = None;
                    } else if m == "ret" {
                        if !ops.is_empty() && !self.ret_seen {
                            self.ret_pop = ops[0].imm;
                        }
                        self.ret_seen = true;
                        if let Some(r64) = self.ret64.get(&k).cloned() {
                            self.value_ret = true;
                            self.i64_ret = true;
                            self.value_rets += 1;
                            self.emit(k, "OPRET", vec![], vec![r64], "");
                        } else if !self.fpu.is_empty() {
                            self.float_ret = true;
                            self.value_ret = true;
                            let v = self.fpu.last().unwrap().clone();
                            self.emit(k, "OPRET", vec![], vec![v], "");
                        } else if self.fn_value && (self.used_after_ret(k, "eax") || (!self.od_ret &&
                            self.reach_defs.get(&(k, "eax")).map_or(false, |ds| !ds.is_empty() &&
                                ds.iter().all(|d| d.idx().map_or(false, |x| ins[x].mnemonic == "call"))))) {
                            self.value_ret = true;
                            let w = self.ret_width(k);
                            if w == 1 {
                                self.byte_rets += 1;
                            }
                            self.value_rets += 1;
                            let v = format!("{}:{}", self.var_read(k, "eax"), if w == 1 { "2001" } else { "1004" });
                            self.emit(k, "OPRET", vec![], vec![v], "");
                        } else {
                            self.emit(k, "OPRET", vec![], vec![], "");
                        }
                    } else if m == "jmp" {
                        let tgt = &ops[0];
                        let inside = tgt.typ == OP_IMM && self.va <= tgt.imm && tgt.imm < self.va + self.size;
                        if inside && !self.fpu.is_empty() && self.od_ret && self.x87_tail(k) {
                            self.float_ret = true;
                            self.value_ret = true;
                            let v = pop(&mut self.fpu);
                            self.emit(k, "OPRET", vec![], vec![v], "");
                        } else if inside {
                            self.emit(k, "OPGOTO", vec![], vec![s("s0:0"), s("->")], &format!("s0=L{:x}", tgt.imm));
                            depth.entry(tgt.imm).or_insert(esp);
                        } else if tgt.typ == OP_IMM || self.is_tailjmp(i) {
                            let mut arity = self.args_read.iter().map(|o| (o - 4).div_euclid(4) + 1).chain([self.max_ret_pop.div_euclid(4)])
                                .max().unwrap();
                            let mut args: Vec<String> = (0..arity.max(0)).map(|j| format!("_a{}:1004", 4 + 4 * j)).collect();
                            for j in 0..arity.max(0) {
                                self.args_read.insert(4 + 4 * j);
                            }
                            let thiscall = self.thiscall(k, None, None);
                            if thiscall && tgt.typ == OP_IMM {
                                let pop_ = self.callee_pop(tgt.imm & 0xFFFFFFFF, 0x1000, 4);
                                if let Some(p) = pop_ {
                                    if p.div_euclid(4) < arity {
                                        arity = p.div_euclid(4);
                                        args = (0..arity.max(0)).map(|j| format!("_a{}:1004", 4 + 4 * j)).collect();
                                    }
                                }
                            }
                            let mut note = if tgt.typ == OP_IMM { format!("s0=?FUN_{:08x}@@YAXXZ", tgt.imm & 0xFFFFFFFF) } else { String::new() };
                            if thiscall {
                                args.insert(0, format!("{}:1004", self.var_read(k, "ecx")));
                                note = format!("{} thiscall=1", note).trim().to_string();
                            }
                            let mut toks = vec![];
                            for x in &args {
                                let t = self.temp("1004");
                                self.emit(k, "OPARG", vec![t.clone()], vec![x.clone()], "");
                                toks.push(t);
                            }
                            let f = if tgt.typ == OP_IMM { format!("?FUN_{:08x}@@YAXXZ:1004", tgt.imm & 0xFFFFFFFF) } else {
                                self.opnd(k, tgt, esp, ebp)
                            };
                            let mut sv = vec![f];
                            sv.extend(toks);
                            if self.fn_value {
                                let r = self.temp("1004");
                                self.emit(k, "OPCALL", vec![r.clone()], sv, &note);
                                self.emit(k, "OPRET", vec![], vec![r], "");
                            } else {
                                self.emit(k, "OPCALL", vec![], sv, &note);
                                self.emit(k, "OPRET", vec![], vec![], "");
                            }
                        } else {
                            unsup("indirect jmp (a switch table?)");
                        }
                    } else if m.starts_with('f') || m == "wait" {
                        self.x87(k, i, esp, ebp);
                    } else if self.is_sse(i) {
                        flags = self.sse(k, i, esp, ebp, flags.clone());
                    } else if m == "test" && self.fcmp.is_some() && ops[0].typ == OP_REG && self.rn(ops[0].reg) == "ah" &&
                        ops[1].typ == OP_IMM {
                        self.fmask = Some(FMask::Mask(ops[1].imm));
                    } else if ccof(m).is_some() || matches!(m, "jp" | "jnp" | "jpe" | "jpo") {
                        let is_last = match (&flags, &self.last_comiss) {
                            (Some(a), Some(b)) => Rc::ptr_eq(a, b),
                            _ => false,
                        };
                        if self.fmask.is_none() && flags.is_some() && is_last && fcc(FMask::Comi, m).is_some() &&
                            env_is("L2C_COMISS", "1", "1") {
                            self.fmask = Some(FMask::Comi);
                            self.fcmp = flags.as_ref().map(|f| (**f).clone());
                        }
                        if let Some(fm) = self.fmask {
                            let jm = match m {
                                "jpe" => "jp",
                                "jpo" => "jnp",
                                "jz" => "je",
                                "jnz" => "jne",
                                x => x,
                            };
                            let Some(cc) = fcc(fm, jm) else {
                                let fs = match fm {
                                    FMask::Comi => s("fcomi"),
                                    FMask::Mask(v) => format!("mask 0x{:x}", v),
                                };
                                unsup(format!("float compare {} with {}", fs, m))
                            };
                            let t = self.temp("9000");
                            let (mut fa, mut fb) = self.fcmp.clone().unwrap_or_else(|| raise("TypeError", "cannot unpack non-iterable NoneType object"));
                            if fa.ends_with(&format!(":{}", f8)) || fb.ends_with(&format!(":{}", f8)) {
                                let rx = Regex::new(&format!(r"^(-?\d+):{}$", f4)).unwrap();
                                let rep = format!("${{1}}:{}", f8);
                                fa = rx.replace(&fa, rep.as_str()).into_owned();
                                fb = rx.replace(&fb, rep.as_str()).into_owned();
                            }
                            self.emit(k, "OPCMP", vec![t.clone()], vec![fa, fb], "");
                            let fneg = cc.starts_with('!');
                            let tg = ops[0].imm;
                            self.emit(k, "OPBRANCH", vec![], vec![s("s0:0"), t, s("->")],
                                      &format!("cc={} s0=L{:x}{}", cc.trim_start_matches('!'), tg, if fneg { " fneg=1" } else { "" }));
                            depth.entry(tg).or_insert(esp);
                            let f = self.fpu.clone();
                            self.fpu_at.entry(tg).or_insert(f);
                            let p = self.lines.len() - 2;
                            self.fpu_branch(tg, p);
                            self.fcmp = None;
                            self.fmask = None;
                            return;
                        }
                        let Some(cc) = ccof(m) else { unsup("parity branch") };
                        let tgt = ops[0].imm;
                        let t = self.temp("9000");
                        let (a, b2) = flags.as_ref().map(|f| (**f).clone()).unwrap_or((s("0:1004"), s("0:1004")));
                        self.emit(k, "OPCMP", vec![t.clone()], vec![a, b2], "");
                        self.emit(k, "OPBRANCH", vec![], vec![s("s0:0"), t, s("->")], &format!("cc={} s0=L{:x}", cc, tgt));
                        depth.entry(tgt).or_insert(esp);
                        let f = self.fpu.clone();
                        self.fpu_at.entry(tgt).or_insert(f);
                        let p = self.lines.len() - 2;
                        self.fpu_branch(tgt, p);
                    } else if m == "sbb" && ops.len() == 2 && ops[0].typ == OP_REG && ops[1].typ == OP_REG && ops[0].reg == ops[1].reg {
                        let Some((a, b2, cc)) = self.carry.clone() else { unsup("sbb after an unknown carry") };
                        let dn = self.var_written(k, full(self.rn(ops[0].reg)));
                        self.emit(k, "OPSETCC", vec![format!("{}:1004", dn)], vec![a.clone(), b2.clone()], &format!("cc={} neg=1", cc));
                        self.bform.insert(dn, ("mask", (a, b2, cc)));
                        flags = None;
                        self.carry = None;
                    } else if (m == "adc" || m == "sbb") && ops.len() == 2 && self.carry.is_some() {
                        let (ca, cb, cc) = self.carry.clone().unwrap();
                        let x = self.opnd(k, &ops[0], esp, ebp);
                        let y = self.opnd(k, &ops[1], esp, ebp);
                        let d = self.dst(k, &ops[0], esp, ebp);
                        let c = format!("{}:1004", head(&self.temp("1004")));
                        let t = self.temp("1004");
                        self.emit(k, "OPSETCC", vec![c.clone()], vec![ca, cb], &format!("cc={}", cc));
                        let o = if m == "adc" { "add" } else { "sub" };
                        self.emit(k, o, vec![t.clone()], vec![x, y], "");
                        self.emit(k, o, vec![d.clone()], vec![t, c], "");
                        flags = fl(d, s("0:1004"));
                        self.carry = None;
                    } else if m.starts_with("set") && ccof(&format!("j{}", &m[3..])).is_some() && !ops.is_empty() && ops[0].typ == OP_REG {
                        let (a, b2) = flags.as_ref().map(|f| (**f).clone()).unwrap_or((s("0:1004"), s("0:1004")));
                        if flags.is_none() {
                            unsup(format!("set{} without a compare", &m[3..]));
                        }
                        let rr = full(self.rn(ops[0].reg));
                        let pre0 = self.od_ret && k >= 2 && matches!(ins[k - 1].mnemonic.as_str(), "cmp" | "test") &&
                            ins[k - 2].mnemonic == "xor" && ins[k - 2].op_str == format!("{0}, {0}", rr);
                        let d = format!("{}:2001", self.var_written(k, rr));
                        self.emit(k, "OPSETCC", vec![d], vec![a, b2], &format!("cc={}{}", ccof(&format!("j{}", &m[3..])).unwrap(),
                                                                               if pre0 { " pre0=1" } else { "" }));
                    } else if m.starts_with("set") && ccof(&format!("j{}", &m[3..])).is_some() && !ops.is_empty() && ops[0].typ == OP_MEM {
                        let Some(f) = flags.clone() else { unsup(format!("set{} without a compare", &m[3..])) };
                        let (a, b2) = (*f).clone();
                        let t = format!("{}:2001", head(&self.temp("1004")));
                        self.emit(k, "OPSETCC", vec![t.clone()], vec![a, b2], &format!("cc={}", ccof(&format!("j{}", &m[3..])).unwrap()));
                        let d = self.dst(k, &ops[0], esp, ebp);
                        self.emit(k, "OPASSIGN", vec![d], vec![t], "");
                    } else if m == "cmp" || m == "test" {
                        let mut a = self.opnd(k, &ops[0], esp, ebp);
                        let mut b2 = self.opnd(k, &ops[1], esp, ebp);
                        if m == "test" && a == b2 {
                            b2 = s("0:1004");
                        } else if m == "test" {
                            let t = format!("{}:{}", head(&self.temp("1004")), tail(&a));
                            self.emit(k, "and", vec![t.clone()], vec![a.clone(), b2.clone()], "");
                            b2 = format!("0:{}", tail(&a));
                            a = t;
                        }
                        flags = fl(a.clone(), b2.clone());
                        self.carry = if m == "cmp" { Some((a, b2, s("b"))) } else { None };
                    } else if m == "mov" && ops[0].typ == OP_REG && ops[1].typ == OP_REG && ops[0].reg == ops[1].reg {
                    } else if m == "mov" && ops[0].typ == OP_REG && ops[1].typ == OP_REG && self.rn(ops[1].reg) == "esp" &&
                        self.rn(ops[0].reg) != "ebp" {
                        self.esp_alias.insert(k, esp);
                    } else if self.od_ret && m == "mov" && ops[0].typ == OP_MEM && ops[1].typ == OP_REG && self.rn(ops[1].reg) == "esp" &&
                        ebp.is_some() && ops[0].mem.base != 0 && self.rn(ops[0].mem.base) == "ebp" && ops[0].mem.index == 0 &&
                        self.out_top.is_some() && !self.eh_ins.contains(&k) && k >= 1 && ins[k - 1].mnemonic == "sub" &&
                        ins[k - 1].op_str.starts_with("esp, ") {
                        let nest = if env_is("L2C_NESTED", "1", "1") { self.nested_inplace(k, ebp.unwrap()) } else { None };
                        if let Some((end, base, sig, slots)) = nest {
                            let t = self.temp("1004");
                            let fname = self.frame_name(base, "1004");
                            self.emit(k, "OPASSIGN", vec![t.clone()], vec![fname], "s0=&");
                            let n = int0(ins[k - 1].op_str.split(',').nth(1).unwrap())
                                .unwrap_or_else(|| raise("ValueError", "invalid literal for int() with base 0"));
                            self.out_args.insert(esp, (t, n));
                            self.bn_block.insert(esp, sig);
                            let e = ebp.unwrap();
                            self.inplace_slots.extend([e + slots.0, e + slots.1, e + slots.2]);
                            self.skip.extend(k + 1..end);
                            return;
                        }
                        let e = ebp.unwrap() + ops[0].mem.disp;
                        self.slot_esp.insert(e, esp);
                        self.inplace_slots.insert(e);
                        self.inplace_at = Some(esp);
                    } else if self.od_ret && m == "mov" && ops[0].typ == OP_REG && ops[1].typ == OP_MEM && ops[1].mem.base != 0 &&
                        self.rn(ops[1].mem.base) == "ebp" && ops[1].mem.index == 0 && ebp.is_some() &&
                        self.slot_esp.contains_key(&(ebp.unwrap() + ops[1].mem.disp)) {
                        let v = self.slot_esp[&(ebp.unwrap() + ops[1].mem.disp)];
                        self.esp_alias.insert(k, v);
                        self.inplace_alias.insert(k);
                    } else if matches!(m, "mov" | "movzx" | "movsx") {
                        let mut src_ = self.opnd(k, &ops[1], esp, ebp);
                        if m == "movsx" && (src_.ends_with(":2001") || src_.ends_with(":2002")) {
                            let ext = if src_.ends_with(":2001") { ":1001" } else { ":1002" };
                            src_ = format!("{}{}", &src_[..src_.len() - 5], ext);
                        }
                        let d = self.dst(k, &ops[0], esp, ebp);
                        self.emit(k, "OPASSIGN", vec![d], vec![src_], "");
                    } else if m == "lea" && ops[1].mem.base == ops[0].reg && ops[1].mem.index == 0 && ops[1].mem.disp == 0 {
                    } else if m == "lea" {
                        self.lea(k, ops, esp, ebp);
                    } else if let Some(ar) = arith(m) {
                        let d = self.dst(k, &ops[0], esp, ebp);
                        if m == "xor" && ops[0].typ == OP_REG && ops.len() == 2 && ops[1].typ == OP_REG && ops[0].reg == ops[1].reg {
                            self.emit(k, "OPASSIGN", vec![d.clone()], vec![s("0:1004")], "");
                            flags = fl(d, s("0:1004"));
                            return;
                        }
                        if (m == "or" || m == "and") && ops[0].typ == OP_REG && ops[0].size == 4 && ops.len() == 2 &&
                            ops[1].typ == OP_IMM && (ops[1].imm & 0xFFFFFFFF) == (if m == "or" { 0xFFFFFFFF } else { 0 }) && {
                                let ds = self.reach_defs.get(&(k, full(self.rn(ops[0].reg))));
                                match ds {
                                    // the default {("undef",)}: a 1-tuple, d[0] "undef"
                                    None => true,
                                    Some(ds) => ds.iter().all(|x| x.idx().map_or(true, |q| ins[q].mnemonic == "call")),
                                }
                            } {
                            let v = if m == "or" { "-1:1004" } else { "0:1004" };
                            self.emit(k, "OPASSIGN", vec![d.clone()], vec![s(v)], "");
                            flags = fl(d, s("0:1004"));
                            return;
                        }
                        let a = self.opnd(k, &ops[0], esp, ebp);
                        let b2 = if ops.len() > 1 { self.opnd(k, &ops[1], esp, ebp) } else { s("1:1004") };
                        let bf = self.bform.get(head(&a)).cloned();
                        if let Some((kind, c)) = &bf {
                            if *kind == "mask" && m == "add" && b2 == "1:1004" {
                                let nc = (c.0.clone(), c.1.clone(), invcc(&c.2).to_string());
                                self.emit(k, "OPSETCC", vec![d.clone()], vec![nc.0.clone(), nc.1.clone()], &format!("cc={}", nc.2));
                                self.bform.insert(head(&d).to_string(), ("bool", nc));
                                flags = fl(d, s("0:1004"));
                                self.carry = None;
                                return;
                            }
                            if *kind == "mask" && m == "and" {
                                self.emit(k, "OPSELECT", vec![d.clone()], vec![c.0.clone(), c.1.clone(), b2.clone(), s("0:1004")],
                                          &format!("cc={}", c.2));
                                flags = fl(d, s("0:1004"));
                                self.carry = None;
                                return;
                            }
                        }
                        let a_old = if m == "add" && head(&d) == head(&a) && self.adc_follows(k) {
                            let t0 = self.temp("1004");
                            self.emit(k, "OPASSIGN", vec![t0.clone()], vec![a.clone()], "");
                            t0
                        } else {
                            a.clone()
                        };
                        self.emit(k, ar, vec![d.clone()], vec![a.clone(), b2.clone()], "");
                        flags = fl(d.clone(), s("0:1004"));
                        self.carry = if m == "sub" { Some((a, b2, s("b"))) } else if m == "add" && !d.starts_with('[') {
                            Some((d, a_old, s("b")))
                        } else {
                            None
                        };
                    } else if m == "imul" {
                        let d = self.dst(k, &ops[0], esp, ebp);
                        let src_ops: Vec<Op> = if ops.len() > 1 { ops[1..].to_vec() } else { ops.to_vec() };
                        let mut srcs: Vec<String> = src_ops.iter().map(|o| self.opnd(k, o, esp, ebp)).collect();
                        if ops.len() == 2 {
                            let a = self.opnd(k, &ops[0], esp, ebp);
                            srcs.insert(0, a);
                        }
                        srcs.truncate(2);
                        self.emit(k, "OPMUL", vec![d], srcs, "");
                    } else if m == "inc" || m == "dec" {
                        let d = self.dst(k, &ops[0], esp, ebp);
                        let x = self.opnd(k, &ops[0], esp, ebp);
                        self.emit(k, if m == "inc" { "add" } else { "sub" }, vec![d.clone()], vec![x, s("1:1004")], "");
                        flags = fl(d, s("0:1004"));
                    } else if m == "neg" || m == "not" {
                        let d = self.dst(k, &ops[0], esp, ebp);
                        let x = self.opnd(k, &ops[0], esp, ebp);
                        let bf = if m == "neg" { self.bform.get(head(&x)).cloned() } else { None };
                        if let Some((kind, c)) = bf {
                            let nsn = kind == "mask" && c.1 == "0:1004" && c.2 == "ne" && self.od_ret;
                            self.emit(k, "OPSETCC", vec![d.clone()], vec![c.0.clone(), c.1.clone()],
                                      &format!("cc={}{}", c.2, if kind == "bool" { " neg=1" } else if nsn { " nsn=1" } else { "" }));
                            self.bform.insert(head(&d).to_string(), (if kind == "mask" { "bool" } else { "mask" }, c.clone()));
                            flags = fl(d, s("0:1004"));
                            self.carry = Some(c);
                            return;
                        }
                        self.emit(k, m, vec![d.clone()], vec![x.clone()], "");
                        flags = fl(d, s("0:1004"));
                        if m == "neg" {
                            self.carry = Some((x, s("0:1004"), s("ne")));
                        }
                    } else if m == "cdq" {
                    } else if m == "idiv" || m == "div" {
                        let ty = if m == "idiv" { "1004" } else { "2004" };
                        let num = format!("{}:{}", self.var_read(k, "eax"), ty);
                        let den = format!("{}:{}", head(&self.opnd(k, &ops[0], esp, ebp)), ty);
                        let d = format!("{}:{}", self.var_written(k, "eax"), ty);
                        self.emit(k, "OPDIV", vec![d], vec![num.clone(), den.clone()], "");
                        let d = format!("{}:{}", self.var_written(k, "edx"), ty);
                        self.emit(k, "OPMOD", vec![d], vec![num, den], "");
                    } else if m == "rep movsd" || m == "rep movsb" || (m == "rep" && i.op_str.starts_with("movs")) ||
                        ((i.op_str.starts_with("movsd") || i.op_str.starts_with("movsb")) && m == "rep") {
                        self.block_copy(k, i);
                    } else if m == "rep stosd" || m == "rep stosb" {
                        self.block_fill(k, i);
                    } else if (m == "movsd" || m == "movsb") && ops.is_empty() {
                        unsup("string move without rep");
                    } else if matches!(m, "lock xadd" | "xadd" | "xchg" | "lock xchg") && ops.len() == 2 &&
                        (ops[0].typ == OP_MEM || ops[1].typ == OP_MEM) {
                        flags = self.interlocked(k, i, esp, ebp);
                    } else if m == "rdtsc" {
                        if self.readers(Def::at(k, "edx")).is_empty() {
                            let d = format!("{}:2004", self.var_written(k, "eax"));
                            self.emit(k, "OPCALL", vec![d], vec![s("?__lift_rdtsc@@YAXXZ:1004")], "s0=?__lift_rdtsc@@YAXXZ");
                            return;
                        }
                        let t = self.temp("2008");
                        self.emit(k, "OPCALL", vec![t.clone()], vec![s("?__lift_rdtsc@@YAXXZ:1004")], "s0=?__lift_rdtsc@@YAXXZ");
                        let n = head(&t).to_string();
                        let d = format!("{}:2004", self.var_written(k, "eax"));
                        self.emit(k, "OPASSIGN", vec![d], vec![format!("{}:2004", n)], "");
                        let h = self.temp("2008");
                        self.emit(k, "shr", vec![h.clone()], vec![t, s("32:1004")], "");
                        let d = format!("{}:2004", self.var_written(k, "edx"));
                        self.emit(k, "OPASSIGN", vec![d], vec![format!("{}:2004", head(&h))], "");
                    } else if m == "nop" || m == "int3" || m.starts_with("npad") {
                    } else {
                        unsup(format!("instruction {}", m));
                    }
                });
                if let Err(ex) = r {
                    if !self.partial || !matches!(ex.kind, "Unsupported" | "IndexError" | "KeyError" | "ValueError" | "AttributeError" | "TypeError") {
                        std::panic::panic_any(ex);
                    }
                    let why: String = re!(r"\s+").replace_all(&ex.msg, "_").chars().take(80).collect();
                    self.lines.push(format!("I {:x} OPUNSUP 0 0 | <- ; why={}", ins[k].address, why));
                }
            }
            let last = &ins[*b.last().unwrap()];
            if last.mnemonic != "jmp" && last.mnemonic != "ret" && bn + 1 < bl.len() {
                depth.entry(ins[bl[bn + 1][0]].address).or_insert(esp);
            }
        }
        self.size_indexed();
        self.lines.clone()
    }

    /// var_read of a switch's index register (None: Python's `"_u_" + None`, a TypeError).
    fn var_read_opt(&self, k: usize, r: Option<Reg>) -> String {
        match r {
            Some(r) => self.var_read(k, r),
            None => raise("TypeError", "can only concatenate str (not \"NoneType\") to str"),
        }
    }

    /// Each register-indexed local array as one object of its own extent.
    pub fn size_indexed(&mut self) {
        if self.indexed.is_empty() {
            return;
        }
        let mut acc: BTreeSet<i64> = BTreeSet::new();
        let mut lea: BTreeSet<i64> = BTreeSet::new();
        let ins = self.ins.clone();
        for (k, i) in ins.iter().enumerate() {
            let Some(&(esp, ebp)) = self.at.get(&k) else { continue };
            for o in &i.operands {
                if o.typ != OP_MEM || o.mem.base == 0 || o.mem.index != 0 {
                    continue;
                }
                let b = self.rn(o.mem.base);
                if b == "esp" || (b == "ebp" && ebp.is_some()) {
                    let off = (if b == "esp" { esp } else { ebp.unwrap() }) + o.mem.disp;
                    if i.mnemonic == "lea" { lea.insert(off) } else { acc.insert(off) };
                }
            }
        }
        let mut bases: Vec<i64> = self.indexed.keys().copied().collect();
        bases.sort();
        let mut groups: Vec<(i64, i64)> = vec![];
        for o in bases {
            if let Some(g) = groups.last() {
                if o - g.0 < g.1 {
                    continue;
                }
            }
            groups.push((o, self.indexed[&o]));
        }
        for (n, &(o, sc)) in groups.iter().enumerate() {
            let mut end = o;
            while acc.contains(&(end + sc)) || lea.contains(&(end + sc)) {
                end += sc;
            }
            let mut nxt: Vec<i64> = lea.iter().copied().filter(|&x| x > end).collect();
            if n + 1 < groups.len() {
                nxt.push(groups[n + 1].0);
            }
            if nxt.is_empty() || *nxt.iter().min().unwrap() >= 0 {
                self.aggregates.insert((o, -o));
                continue;
            }
            let cnt = (nxt.iter().min().unwrap() - o).div_euclid(sc);
            let mut p2 = 1;
            while p2 * 2 <= cnt {
                p2 *= 2;
            }
            let size = (p2 * sc).max(end + sc - o);
            self.aggregates.insert((o, size.min(-o)));
        }
    }

    /// SSE scalars as typed IL (e004 / e008 at Lower's entry on /arch:SSE).
    fn sse(&mut self, k: usize, i: &Ins, esp: i64, ebp: Option<i64>, flags: Flags) -> Flags {
        let m = i.mnemonic.as_str();
        let ops = &i.operands;
        if sse_move(m).is_some() {
            let d = self.dst(k, &ops[0], esp, ebp);
            let sv = self.opnd(k, &ops[1], esp, ebp);
            self.emit(k, "OPASSIGN", vec![d], vec![sv], "");
            return flags;
        }
        if let Some((op, _ty)) = sse_op(m) {
            let d = self.dst(k, &ops[0], esp, ebp);
            let a = self.opnd(k, &ops[0], esp, ebp);
            let b = self.opnd(k, &ops[1], esp, ebp);
            self.emit(k, op, vec![d], vec![a, b], "");
            return flags;
        }
        if m == "xorps" || m == "xorpd" {
            if ops[1].typ == OP_REG && ops[1].reg == ops[0].reg {
                let d = self.dst(k, &ops[0], esp, ebp);
                self.emit(k, "OPASSIGN", vec![d], vec![format!("0:{}", self.sse_ty(i))], "");
            } else {
                let d = self.dst(k, &ops[0], esp, ebp);
                let a = self.opnd(k, &ops[0], esp, ebp);
                self.emit(k, "neg", vec![d], vec![a], "");
            }
            return flags;
        }
        if matches!(m, "comiss" | "ucomiss" | "comisd" | "ucomisd") {
            let a = self.opnd(k, &ops[0], esp, ebp);
            let b = self.opnd(k, &ops[1], esp, ebp);
            let ab = Rc::new((a, b));
            if k + 1 < self.ins.len() && self.ins[k + 1].mnemonic == "lahf" {
                self.fcmp = Some((*ab).clone());
            }
            self.last_comiss = Some(ab.clone());
            return Some(ab);
        }
        if m == "cvtsi2ss" || m == "cvtsi2sd" {
            let src = self.opnd(k, &ops[1], esp, ebp);
            let d = self.dst(k, &ops[0], esp, ebp);
            self.emit(k, "OPASSIGN", vec![d], vec![src], "");
            return flags;
        }
        if m == "cvtss2si" || ((m == "maxss" || m == "minss") && ops[0].typ == OP_REG) {
            return self.sse_helper(k, i, esp, ebp, flags);
        }
        if matches!(m, "cvttss2si" | "cvttsd2si" | "cvtss2sd" | "cvtsd2ss") {
            let mut d = self.dst(k, &ops[0], esp, ebp);
            if m.starts_with("cvtt") {
                d = format!("{}:1004", head(&d));
            } else if m == "cvtsd2ss" {
                d = format!("{}:e004", head(&d));
            }
            let mut src = self.opnd(k, &ops[1], esp, ebp);
            if m == "cvtsd2ss" && src.ends_with(":e004") && ops[1].typ == OP_REG {
                src = format!("{}:e008", head(&src));
            }
            self.emit(k, "OPASSIGN", vec![d], vec![src], "");
            return flags;
        }
        unsup(format!("sse {}", m))
    }

    /// Spore's vetted inline-asm float helpers (spore-decomp match/include/sse_helpers.h).
    fn sse_helper(&mut self, k: usize, i: &Ins, esp: i64, ebp: Option<i64>, flags: Flags) -> Flags {
        let m = i.mnemonic.as_str();
        let ops = &i.operands;
        let blk: Vec<usize> = self.bl.iter().find(|b| b.contains(&k)).cloned().unwrap_or_else(|| vec![k]);
        let ins = self.ins.clone();
        let fwd = |me: &mut Lifter, j: usize, op: &Op| -> String {
            let tok = me.opnd(j, op, esp, ebp);
            if op.typ != OP_MEM || !re!(r"^_[la]\d+:").is_match(&tok) {
                return tok;
            }
            let mut q = j as i64 - 1;
            while q > blk[0] as i64 - 1 {
                let qu = q as usize;
                let x = &ins[qu];
                if x.mnemonic == "movss" && x.operands[0].typ == OP_MEM && x.operands[1].typ == OP_REG && me.at.contains_key(&qu) {
                    let (e, b) = me.at[&qu];
                    if me.opnd(qu, &x.operands[0], e, b) == tok {
                        return me.opnd(qu, &x.operands[1], e, b);
                    }
                }
                if x.mnemonic == "call" || (!x.operands.is_empty() && x.operands[0].typ == OP_MEM && me.at.contains_key(&qu) && {
                    let (e, b) = me.at[&qu];
                    me.opnd(qu, &x.operands[0], e, b) == tok
                }) {
                    break;
                }
                q -= 1;
            }
            tok
        };
        let one = |me: &Lifter, tok: &str| -> bool {
            match re!(r"^\?g_([0-9a-f]{8})@@3HA:").captures(tok) {
                Some(mg) => me.dword(i64::from_str_radix(&mg[1], 16).unwrap()) == Some(0x3f800000),
                None => false,
            }
        };
        let call = |me: &mut Lifter, fname: &str, d: String, args: Vec<String>, ty: &str| {
            let (mut fname, mut args) = (fname.to_string(), args);
            if fname == "SseSaturate" && one(me, &args[1]) {
                fname = s("SseClamp01");
                args.truncate(1);
            }
            let a: Vec<String> = args.iter().map(|_| me.temp(ty)).collect();
            for (t, x) in a.iter().zip(args.iter()) {
                let v = if x.ends_with(":e004") || x.ends_with(":5004") || x.ends_with(":4004") { format!("{}:e004", head(x)) } else { x.clone() };
                me.emit(k, "OPARG", vec![t.clone()], vec![v], "");
            }
            let f = format!("?__lift_{}@@YAXXZ", fname);
            let mut sv = vec![format!("{}:1004", f)];
            sv.extend(a);
            me.emit(k, "OPCALL", vec![d], sv, &format!("s0={}", f));
        };
        if m == "cvtss2si" {
            let q: Vec<&Ins> = ins.iter().skip(k + 1).take(5).collect();
            let sh: Vec<&str> = q.iter().map(|x| x.mnemonic.as_str()).collect();
            if q.len() == 5 && sh[..2] == ["cvtsi2ss", "mov"] && (sh[2] == "sub" || sh[2] == "add") && sh[3] == "ucomiss" &&
                sh[4] == "cmovb" && ops[0].typ == OP_REG {
                let r = self.rn(ops[0].reg);
                let flo = q[2].mnemonic == "sub";
                let d = format!("{}:1004", self.var_written(k + 5, full(r)));
                self.skip.extend(k + 1..k + 6);
                let x = self.opnd(k, &ops[1], esp, ebp);
                call(self, if flo { "SseFloorToInt" } else { "SseCeilToInt" }, d, vec![x], "e004");
                return None;
            }
            let d = format!("{}:1004", head(&self.dst(k, &ops[0], esp, ebp)));
            let x = self.opnd(k, &ops[1], esp, ebp);
            call(self, "SseRoundToInt", d, vec![x], "e004");
            return flags;
        }
        let reg = ops[0].reg;
        let nx = ins.get(k + 1);
        let mut hi: Option<String> = None;
        if let Some(nx) = nx {
            if m == "maxss" && nx.mnemonic == "minss" && nx.operands[0].typ == OP_REG && nx.operands[0].reg == reg {
                hi = Some(fwd(self, k + 1, &nx.operands[1]));
                self.skip.insert(k + 1);
            }
        }
        if m == "minss" {
            unsup("minss without a maxss (no helper)");
        }
        let pv = if k > 0 { Some(&ins[k - 1]) } else { None };
        let zero = pv.map_or(false, |p| p.mnemonic == "xorps" && p.operands[0].reg == reg && reg == p.operands[1].reg);
        let hi_t = hi.as_ref().map_or(false, |h| !h.is_empty());
        let d = if !hi_t { self.dst(k, &ops[0], esp, ebp) } else { format!("{}:e004", self.var_written(k + 1, self.rn(reg))) };
        let x = fwd(self, k, &ops[1]);
        let mut extra = vec![];
        if hi_t {
            extra.push(hi.clone().unwrap());
        }
        if zero {
            let mut a = vec![x];
            a.extend(extra);
            call(self, if hi_t { "SseSaturate" } else { "SseMaxZero" }, d, a, "e004");
        } else {
            let cur = self.opnd(k, &ops[0], esp, ebp);
            let mut a = vec![cur, x];
            a.extend(extra);
            call(self, if hi_t { "SseClamp" } else { "SseMax" }, d, a, "e004");
        }
        flags
    }

    /// `lock xadd [m], r` is r = _InterlockedExchangeAdd(&m, r), `xchg [m], r` r = _InterlockedExchange(&m, r).
    fn interlocked(&mut self, k: usize, i: &Ins, _esp: i64, _ebp: Option<i64>) -> Flags {
        let ops = &i.operands;
        let (mo, ro) = if ops[0].typ == OP_MEM { (&ops[0], &ops[1]) } else { (&ops[1], &ops[0]) };
        if ro.typ != OP_REG || ro.size != 4 {
            unsup("interlocked operand");
        }
        let mm = &mo.mem;
        let base = self.rno(mm.base);
        if base.is_none() || mm.index != 0 || matches!(base, Some("esp") | Some("ebp")) {
            unsup("interlocked address");
        }
        let mut addr = format!("{}:1004", self.var_read(k, full(base.unwrap())));
        if mm.disp != 0 {
            let t = self.temp("1004");
            self.emit(k, "add", vec![t.clone()], vec![addr, format!("{}:1004", mm.disp)], "");
            addr = t;
        }
        let r = full(self.rn(ro.reg));
        let mut fname = format!("?__lift_{}@@YAXXZ", if i.mnemonic.contains("xadd") { "xadd" } else { "xchg" });
        let mut v = self.consts.get(&self.var_read(k, r)).copied().flatten();
        let d = self.one_def(k, r);
        if v.is_none() {
            if let Some(d) = d {
                let di = &self.ins[d];
                if (di.mnemonic == "mov" || di.mnemonic == "or") && di.operands[1].typ == OP_IMM &&
                    (di.mnemonic == "mov" || di.operands[1].imm & 0xFFFFFFFF == 0xFFFFFFFF) {
                    v = Some(di.operands[1].imm & 0xFFFFFFFF);
                }
            }
        }
        let nx = self.ins.get(k + 1).cloned();
        if let (true, Some(v), Some(nx)) = (i.mnemonic.contains("xadd"), v, &nx) {
            if (v & 0xFFFFFFFF == 1 || v & 0xFFFFFFFF == 0xFFFFFFFF) &&
                nx.mnemonic == (if v & 0xFFFFFFFF == 1 { "inc" } else { "dec" }) && nx.op_str == r {
                fname = format!("?__lift_{}@@YAXXZ", if v & 0xFFFFFFFF == 1 { "inc" } else { "dec" });
                self.skip.insert(k + 1);
                let a = vec![self.temp("1004")];
                self.emit(k, "OPARG", vec![a[0].clone()], vec![addr], "");
                let res = format!("{}:1004", self.var_written(k + 1, r));
                let mut sv = vec![format!("{}:1004", fname)];
                sv.extend(a);
                self.emit(k, "OPCALL", vec![res.clone()], sv, &format!("s0={}", fname));
                return fl(res, s("0:1004"));
            }
        }
        let a = vec![self.temp("1004"), self.temp("1004")];
        self.emit(k, "OPARG", vec![a[0].clone()], vec![addr], "");
        let rv = format!("{}:1004", self.var_read(k, r));
        self.emit(k, "OPARG", vec![a[1].clone()], vec![rv], "");
        let d = format!("{}:1004", self.var_written(k, r));
        let mut sv = vec![format!("{}:1004", fname)];
        sv.extend(a);
        self.emit(k, "OPCALL", vec![d], sv, &format!("s0={}", fname));
        None
    }

    /// `rep stosd` (edi, eax, ecx dwords): memset when eax is 0 or one byte repeated.
    fn block_fill(&mut self, k: usize, i: &Ins) {
        let v = self.consts.get(&self.var_read(k, "eax")).copied().flatten();
        let Some(v) = v else { unsup("rep stos of a non-constant") };
        let v = v & 0xFFFFFFFF;
        let mut unit = if i.mnemonic.ends_with('d') { 4 } else { 1 };
        if unit == 4 && v != 0 && v != 0xFFFFFFFF && [0, 8, 16, 24].iter().map(|s_| (v >> s_) & 0xFF).collect::<BTreeSet<_>>().len() != 1 {
            unsup(format!("rep stosd of 0x{:x}", v));
        }
        let mut n = format!("{}:1004", self.var_read(k, "ecx"));
        self.note_aggregate(k, &["edi"], &n, unit);
        let c = self.consts.get(head(&n)).copied().flatten();
        if let Some(c) = c {
            if c != 0 && c > 0 {
                n = format!("{}:1004", c * unit);
                unit = 1;
            }
        }
        if unit > 1 {
            let t = self.temp("1004");
            self.emit(k, "shl", vec![t.clone()], vec![n, s("2:1004")], "");
            n = t;
        }
        let a = vec![self.temp("1004"), self.temp("1004"), self.temp("1004")];
        let e = format!("{}:1004", self.var_read(k, "edi"));
        self.emit(k, "OPARG", vec![a[0].clone()], vec![e], "");
        self.emit(k, "OPARG", vec![a[1].clone()], vec![format!("{}:1004", v & 0xFF)], "");
        self.emit(k, "OPARG", vec![a[2].clone()], vec![n], "");
        let mut sv = vec![s("?__lift_memset@@YAXXZ:1004")];
        sv.extend(a);
        self.emit(k, "OPCALL", vec![], sv, "s0=?__lift_memset@@YAXXZ");
    }

    /// (name, argument count) when va is a CRT x87 math helper (`__CIsqrt` ..), by fingerprint.
    pub fn crt_math(&mut self, va: i64) -> Option<(String, i64)> {
        if !self.crt.contains_key(&va) {
            let v = crate::crtfp::match_(&self.img, va);
            self.crt.insert(va, v);
        }
        self.crt[&va].clone()
    }

    fn note_aggregate(&mut self, k: usize, regs: &[Reg], n: &str, unit: i64) {
        let c = self.consts.get(head(n)).copied().flatten();
        let Some(c) = c else { return };
        if c == 0 || c <= 0 {
            return;
        }
        for &r in regs {
            let off = self.frame_addr.get(&self.var_read(k, r)).copied();
            if let Some(off) = off {
                if off < 0 {
                    self.aggregates.insert((off, c * unit));
                }
            }
        }
    }

    /// `rep movsd` (edi <- esi, ecx dwords): a memcpy of the same size.
    fn block_copy(&mut self, k: usize, i: &Ins) {
        let mut unit = if format!("{} {}", i.mnemonic, i.op_str).contains("movsd") { 4 } else { 1 };
        let mut n = format!("{}:1004", self.var_read(k, "ecx"));
        let c = self.consts.get(head(&n)).copied().flatten();
        let d = self.reach_defs.get(&(k, "edi")).filter(|ds| ds.len() == 1).map(|ds| ds.iter().next().unwrap().idx()).flatten();
        let cpos = c.map_or(false, |c| c != 0 && c > 0);
        if let Some(d) = d {
            if self.esp_alias.contains_key(&d) && cpos && self.out_top.is_some() {
                let off = self.esp_alias[&d];
                self.note_aggregate(k, &["esi"], &n, unit);
                let src = format!("{}:1004", self.var_read(k, "esi"));
                self.out_args.insert(off, (src, c.unwrap() * unit));
                self.bv_block.insert(off, c.unwrap() * unit);
                return;
            }
        }
        self.note_aggregate(k, &["esi", "edi"], &n, unit);
        let nb = self.var_tail(k, unit, c);
        if let Some(nb) = nb {
            n = nb;
            unit = 1;
        } else if cpos {
            n = format!("{}:1004", c.unwrap() * unit);
            unit = 1;
        }
        if unit > 1 {
            let t = self.temp("1004");
            self.emit(k, "shl", vec![t.clone()], vec![n, s("2:1004")], "");
            n = t;
        }
        let a = vec![self.temp("1004"), self.temp("1004"), self.temp("1004")];
        let n0 = self.lines.len();
        let e = format!("{}:1004", self.var_read(k, "edi"));
        self.emit(k, "OPARG", vec![a[0].clone()], vec![e], "");
        let e = format!("{}:1004", self.var_read(k, "esi"));
        self.emit(k, "OPARG", vec![a[1].clone()], vec![e], "");
        self.emit(k, "OPARG", vec![a[2].clone()], vec![n], "");
        let mut sv = vec![s("?__lift_memcpy@@YAXXZ:1004")];
        sv.extend(a);
        self.emit(k, "OPCALL", vec![], sv, "s0=?__lift_memcpy@@YAXXZ");
        if unit == 1 && self.lines.len() == n0 + 4 {
            self.hoist_copy(n0);
        }
    }

    /// The value r holds at k, through register copies: the first non-copy definition.
    pub fn copy_root(&self, k: usize, r: Reg) -> Option<(usize, Reg)> {
        let (mut k, mut r) = (k, r);
        for _ in 0..8 {
            let d = self.one_def(k, r)?;
            let i = &self.ins[d];
            if i.mnemonic == "mov" && i.operands[1].typ == OP_REG && i.operands[1].size == 4 {
                k = d;
                r = self.rn(i.operands[1].reg);
                continue;
            }
            return Some((d, r));
        }
        None
    }

    /// cl's memcpy of a variable byte count n: -> n's IL token, the tail in self.skip.
    fn var_tail(&mut self, k: usize, unit: i64, c: Option<i64>) -> Option<String> {
        if unit != 4 || c.map_or(false, |c| c != 0) {
            return None;
        }
        let ds = self.one_def(k, "ecx")?;
        if self.ins[ds].mnemonic != "shr" || self.ins[ds].op_str != "ecx, 2" {
            return None;
        }
        let root = self.copy_root(ds, "ecx");
        let ins = self.ins.clone();
        for j in k + 1..(k + 4).min(ins.len()) {
            let i = &ins[j];
            if i.mnemonic == "and" && i.op_str == "ecx, 3" {
                let nx = ins.get(j + 1);
                if root.is_none() || self.copy_root(j, "ecx") != root || nx.is_none() ||
                    !format!("{} {}", nx.unwrap().mnemonic, nx.unwrap().op_str).contains("movsb") {
                    return None;
                }
                if (k + 1..j).any(|x| {
                    let w = self.regs(&ins[x]).1;
                    w.contains("esi") || w.contains("edi")
                }) {
                    return None;
                }
                self.skip.extend(k + 1..j + 2);
                return Some(format!("{}:1004", self.var_read(ds, "ecx")));
            }
            if i.mnemonic != "mov" || i.operands[0].typ != OP_REG {
                return None;
            }
        }
        None
    }

    /// The copy's IL (lines n0..) goes up to just after its operands' last definition.
    fn hoist_copy(&mut self, n0: usize) {
        let rx = re!(r"([A-Za-z_?$@][\w?$@]*):[0-9a-f]+");
        let mut used: BTreeSet<String> = BTreeSet::new();
        for l in &self.lines[n0..(n0 + 3).min(self.lines.len())] {
            let part = l.splitn(2, "<-").nth(1).unwrap_or_else(|| raise("IndexError", "list index out of range"));
            let part = part.split(';').next().unwrap();
            used.extend(rx.captures_iter(part).map(|c| c[1].to_string()));
        }
        let mut j = n0;
        while j > 0 {
            let l = &self.lines[j - 1];
            if !l.starts_with("I ") || l.contains('[') || re!(r"^I \w+ (OPCALL|OPBRANCH|OPRET|OPARG|OPCMP)").is_match(l) {
                break;
            }
            let part = l.splitn(2, '|').nth(1).unwrap_or_else(|| raise("IndexError", "list index out of range"));
            let part = part.splitn(2, "<-").next().unwrap();
            let ds: BTreeSet<String> = rx.captures_iter(part).map(|c| c[1].to_string()).collect();
            if ds.iter().any(|x| used.contains(x)) || ds.is_empty() {
                break;
            }
            j -= 1;
        }
        if j < n0 {
            let end = (n0 + 4).min(self.lines.len());
            let mut moved: Vec<String> = self.lines[n0..end].to_vec();
            moved.extend(self.lines[j..n0].iter().cloned());
            self.lines.splice(j..end, moved);
        }
    }

    /// 1 when every write reaching the ret at k in eax writes al, else 4.
    pub fn ret_width(&self, k: usize) -> i64 {
        let mut ws: BTreeSet<i64> = BTreeSet::new();
        if let Some(ds) = self.reach_defs.get(&(k, "eax")) {
            for d in ds {
                let Some(x) = d.idx() else { continue };
                let i = &self.ins[x];
                let op = i.operands.first();
                ws.insert(match op {
                    Some(op) if op.typ == OP_REG && full(self.rn(op.reg)) == "eax" => op.size as i64,
                    _ => 4,
                });
            }
        }
        if ws.len() == 1 && ws.contains(&1) { 1 } else { 4 }
    }

    /// A conditional branch to tgt with x87 values live: where its copies go if tgt turns out to be a join.
    pub fn fpu_branch(&mut self, tgt: i64, p: usize) {
        if !self.fpu.is_empty() {
            let f = self.fpu.clone();
            self.fpu_pend.entry(tgt).or_default().push((p, f));
        }
    }

    /// The x87 stack at block a0: the branch's, or a variable assigned on both edges.
    fn fpu_merge(&mut self, a0: i64, fall: Option<Vec<String>>, k: usize) -> Vec<String> {
        let (f4, f8) = f48();
        let st = self.fpu_at[&a0].clone();
        let mut pend = self.fpu_pend.shift_remove(&a0).unwrap_or_default();
        let Some(fall) = fall else { return st };
        if fall.len() != st.len() || pend.is_empty() || pend.iter().any(|p| p.1.len() != st.len()) {
            return st;
        }
        let addr = self.ins[k].address;
        let mut out = st.clone();
        for j in 0..st.len() {
            if pend.iter().all(|p| p.1[j] == fall[j]) {
                continue;
            }
            let ty = if std::iter::once(&fall[j]).chain(pend.iter().map(|p| &p.1[j])).any(|x| x.ends_with(f8)) { f8 } else { f4 };
            let same: BTreeSet<&String> = pend.iter().map(|p| &p.1[j]).collect();
            if same.len() == 1 && re!(r"^_a\d+:").is_match(same.iter().next().unwrap()) {
                let v = (*same.iter().next().unwrap()).clone();
                self.lines.push(format!("I {:x} OPASSIGN 0 0 | {} <- {}", addr, v, fall[j]));
                out[j] = v;
                continue;
            }
            let v = self.temp(ty);
            // sorted(pend, key=-pos) (stable), each position read as it stands when reached
            let mut order: Vec<usize> = (0..pend.len()).collect();
            order.sort_by_key(|&x| -(pend[x].0 as i64));
            for &pi in &order {
                let pp = pend[pi].0;
                let pv = pend[pi].1[j].clone();
                self.lines.insert(pp, format!("I {:x} OPASSIGN 0 0 | {} <- {}", addr, v, pv));
                let c = self.lines.get(pp + 1).cloned().unwrap_or_default();
                if c.contains(" OPCMP ") && !pv.starts_with('[') {
                    let (hd, tl) = match c.find(" <- ") {
                        Some(x) => (&c[..x], &c[x + 4..]),
                        None => (c.as_str(), ""),
                    };
                    let tl2: Vec<&str> = tl.split(' ').map(|t| if t == pv { v.as_str() } else { t }).collect();
                    self.lines[pp + 1] = format!("{} <- {}", hd, tl2.join(" "));
                }
                for xs in self.fpu_pend.values_mut() {
                    for q in xs.iter_mut() {
                        if q.0 >= pp {
                            q.0 += 1;
                        }
                    }
                }
                for (qi, q) in pend.iter_mut().enumerate() {
                    if qi != pi && q.0 >= pp {
                        q.0 += 1;
                    }
                }
            }
            self.lines.push(format!("I {:x} OPASSIGN 0 0 | {} <- {}", addr, v, fall[j]));
            out[j] = v;
        }
        out
    }

    /// (entries read, stack change) of an x87 instruction; None when not modelled.
    pub fn x87_need(&self, i: &Ins) -> Option<(i64, i64)> {
        let m = i.mnemonic.as_str();
        let ops = &i.operands;
        let regs: Vec<i64> = ops.iter().filter(|o| o.typ == OP_REG).map(|o| {
            let n = self.rn(o.reg);
            if n.starts_with("st(") { int10(&n[3..n.len() - 1]).unwrap() } else { 0 }
        }).collect();
        let deep = regs.iter().max().map_or(0, |x| x + 1);
        let mem = ops.iter().any(|o| o.typ == OP_MEM);
        if matches!(m, "fnstsw" | "fstsw" | "fwait" | "wait" | "fnstcw" | "fldcw" | "fnclex") {
            return Some((0, 0));
        }
        if matches!(m, "fldz" | "fld1" | "fldpi" | "fldl2e" | "fldln2" | "fild") || (m == "fld" && mem) {
            return Some((0, 1));
        }
        if m == "fld" {
            return Some((deep, 1));
        }
        if matches!(m, "fstp" | "fistp" | "fisttp" | "fbstp") {
            return Some((deep.max(1), -1));
        }
        if m == "fst" || m == "fist" {
            return Some((deep.max(1), 0));
        }
        if matches!(m, "fchs" | "fabs" | "fsqrt" | "fsin" | "fcos" | "frndint" | "ftst" | "fxam") || fiops(m).is_some() {
            return Some((1, 0));
        }
        if m == "fsincos" || m == "fptan" {
            return Some((1, 1));
        }
        if m == "fpatan" || m == "fyl2x" {
            return Some((2, -1));
        }
        if m == "fxch" {
            return Some((deep.max(2), 0));
        }
        if m == "fcompp" || m == "fucompp" {
            return Some((2, -2));
        }
        if matches!(m, "fcom" | "fucom" | "fcomi" | "fucomi") {
            return Some((if mem || !regs.is_empty() { deep.max(1) } else { 2 }, 0));
        }
        if matches!(m, "fcomp" | "fucomp" | "fcomip" | "fucomip" | "fcompi" | "fucompi") {
            return Some((if mem || !regs.is_empty() { deep.max(1) } else { 2 }, -1));
        }
        let base = if m.ends_with('p') && fops(&m[..m.len() - 1]).is_some() { &m[..m.len() - 1] } else { m };
        if fops(base).is_some() {
            if mem {
                return Some((1, 0));
            }
            if base != m {
                return Some((deep.max(2), -1));
            }
            return Some((deep.max(1), 0));
        }
        None
    }

    /// Does the call at k return a value in st0?
    pub fn st0_after(&mut self, k: usize) -> bool {
        let mut d = 0;
        if self.x87_tail(k + 1) && self.float_fn() {
            return true;
        }
        let ins = self.ins.clone();
        for i in ins.iter().skip(k + 1) {
            let m = i.mnemonic.as_str();
            if matches!(m, "call" | "ret" | "jmp") {
                return false;
            }
            if m.starts_with('j') {
                continue;
            }
            if m.starts_with('f') {
                let Some((need, delta)) = self.x87_need(i) else {
                    return d == 0 && !X87_LOADS.contains(&m) && !(m.starts_with("fnst") || m.starts_with("fstsw") || m.starts_with("fwait"));
                };
                if need > d {
                    return true;
                }
                d += delta;
            }
        }
        false
    }

    /// Is the code from index j (through one `jmp`) only the epilogue and its ret?
    pub fn x87_tail(&mut self, j: usize) -> bool {
        if self.byaddr.is_none() {
            self.byaddr = Some(self.ins.iter().enumerate().map(|(q, i)| (i.address, q)).collect());
        }
        let byaddr = self.byaddr.as_ref().unwrap();
        let mut j = j;
        let mut seen = 0;
        while j < self.ins.len() && seen < 8 {
            let i = &self.ins[j];
            if i.mnemonic == "ret" {
                return true;
            }
            if i.mnemonic == "jmp" && !i.operands.is_empty() && i.operands[0].typ == OP_IMM && byaddr.contains_key(&i.operands[0].imm) {
                j = byaddr[&i.operands[0].imm];
            } else if i.mnemonic == "leave" || i.mnemonic == "pop" || (i.mnemonic == "mov" && i.op_str == "esp, ebp") {
                j += 1;
            } else {
                return false;
            }
            seen += 1;
        }
        false
    }

    /// Does another path return a float (an x87 load right before the epilogue)?
    pub fn float_fn(&mut self) -> bool {
        if self.float_fn_.is_none() {
            let n = self.ins.len();
            let mut v = false;
            for q in 0..n {
                if self.ins[q].mnemonic.starts_with("fld") && self.x87_tail(q + 1) {
                    v = true;
                    break;
                }
            }
            self.float_fn_ = Some(v);
        }
        self.float_fn_.unwrap()
    }

    /// The x87 stack entry an st(i) operand names.
    pub fn st(&self, op: &Op) -> usize {
        let n = self.rn(op.reg);
        let j = if n.starts_with("st(") { int10(&n[3..n.len() - 1]).unwrap() as usize } else { 0 };
        if j >= self.fpu.len() {
            unsup("x87 stack underflow (a value from the caller or a call)");
        }
        self.fpu.len() - 1 - j
    }

    /// The precision of a fild's value.
    pub fn fild_type(&self, k: usize) -> &'static str {
        let (f4, f8) = f48();
        for x in self.ins.iter().skip(k + 1).take(11) {
            let m = x.mnemonic.as_str();
            if m.starts_with('j') || matches!(m, "call" | "ret" | "fild" | "fld" | "fldz" | "fld1") {
                break;
            }
            if m.starts_with('f') && !(m.starts_with("fi") || m.starts_with("fnst") || m.starts_with("fstsw") || m.starts_with("fx")) &&
                x.operands.iter().any(|o| o.typ == OP_MEM) {
                let op = x.operands.iter().find(|o| o.typ == OP_MEM).unwrap();
                return if op.size == 4 { f4 } else { f8 };
            }
        }
        f8
    }

    fn x87(&mut self, k: usize, i: &Ins, esp: i64, ebp: Option<i64>) {
        let (f4, f8) = f48();
        let m = i.mnemonic.as_str();
        let ops = &i.operands;
        let n = self.fpu.len() as i64;
        if m == "fld" || m == "fild" {
            if ops[0].typ == OP_REG {
                let v = self.fpu[self.st(&ops[0])].clone();
                self.fpu.push(v);
            } else if m == "fild" {
                let t = self.temp(self.fild_type(k));
                let src = format!("{}:{}", head(&self.opnd(k, &ops[0], esp, ebp)), mty(ops[0].size));
                self.emit(k, "OPASSIGN", vec![t.clone()], vec![src], "");
                self.fpu.push(t);
            } else {
                let v = self.opnd(k, &ops[0], esp, ebp);
                self.fpu.push(v);
            }
            return;
        }
        if m == "fldz" || m == "fld1" {
            self.fpu.push(format!("{}:{}", if m == "fldz" { "0" } else { "1" }, f4));
            return;
        }
        if m == "fstp" || m == "fst" {
            if self.fpu.is_empty() {
                unsup("x87 stack underflow");
            }
            if ops[0].typ == OP_REG {
                let j = self.st(&ops[0]);
                self.fpu[j] = self.fpu.last().unwrap().clone();
            } else {
                let d = self.opnd(k, &ops[0], esp, ebp);
                let v = self.fpu.last().unwrap().clone();
                self.emit(k, "OPASSIGN", vec![d], vec![v], "");
            }
            if m == "fstp" {
                pop(&mut self.fpu);
            }
            return;
        }
        if let Some(fi) = fiops(m) {
            if self.fpu.is_empty() {
                unsup("x87 stack underflow");
            }
            let c = self.temp(f8);
            let src = format!("{}:{}", head(&self.opnd(k, &ops[0], esp, ebp)), mty(ops[0].size));
            self.emit(k, "OPASSIGN", vec![c.clone()], vec![src], "");
            let mut op = fops(fi).unwrap();
            let (mut a, mut b) = (self.fpu.last().unwrap().clone(), c);
            if op == "subr" || op == "divr" {
                op = if op == "subr" { "sub" } else { "OPDIV" };
                std::mem::swap(&mut a, &mut b);
            }
            let t = self.temp(f8);
            self.emit(k, op, vec![t.clone()], vec![a, b], "");
            *self.fpu.last_mut().unwrap() = t;
            return;
        }
        if funary(m).is_some() || matches!(m, "fpatan" | "fsincos" | "fptan") {
            if self.fpu.is_empty() || (m == "fpatan" && self.fpu.len() < 2) {
                unsup("x87 stack underflow");
            }
            let lib = |me: &mut Lifter, fname: &str, args: Vec<String>| -> String {
                let f = format!("?__lift_{}@@YAXXZ", fname);
                let t = me.temp(f8);
                let mut sv = vec![format!("{}:1004", f)];
                sv.extend(args);
                me.emit(k, "OPCALL", vec![t.clone()], sv, &format!("s0={}", f));
                t
            };
            if let Some(fname) = funary(m) {
                let x = self.fpu.last().unwrap().clone();
                let t = lib(self, fname, vec![x]);
                *self.fpu.last_mut().unwrap() = t;
            } else if m == "fpatan" {
                let a = vec![self.fpu[self.fpu.len() - 2].clone(), self.fpu.last().unwrap().clone()];
                let t = lib(self, "atan2", a);
                pop(&mut self.fpu);
                *self.fpu.last_mut().unwrap() = t;
            } else if m == "fptan" {
                let x = self.fpu.last().unwrap().clone();
                let t = lib(self, "tan", vec![x]);
                *self.fpu.last_mut().unwrap() = t;
                self.fpu.push(format!("1:{}", f4));
            } else {
                let x = self.fpu.last().unwrap().clone();
                let t = lib(self, "sin", vec![x.clone()]);
                *self.fpu.last_mut().unwrap() = t;
                let t = lib(self, "cos", vec![x]);
                self.fpu.push(t);
            }
            return;
        }
        if matches!(m, "fcomi" | "fcomip" | "fucomi" | "fucomip" | "fcompi" | "fucompi") {
            if self.fpu.is_empty() {
                unsup("x87 stack underflow");
            }
            let other = if !ops.is_empty() {
                let o = if ops.len() > 1 { &ops[1] } else { &ops[0] };
                self.fpu[self.st(o)].clone()
            } else {
                self.fpu[pos(self.fpu.len(), -2)].clone()
            };
            self.fcmp = Some((self.fpu.last().unwrap().clone(), other));
            self.fmask = Some(FMask::Comi);
            if m.ends_with('p') || m == "fcompi" || m == "fucompi" {
                pop(&mut self.fpu);
            }
            return;
        }
        let base = if m.ends_with('p') && fops(&m[..m.len() - 1]).is_some() { &m[..m.len() - 1] } else { m };
        if let Some(op0) = fops(base) {
            let (dst, a, b): (i64, String, String);
            if ops.is_empty() {
                let (d, sr) = (n - 2, n - 1);
                dst = d;
                a = self.fpu[pos(self.fpu.len(), d)].clone();
                b = self.fpu[pos(self.fpu.len(), sr)].clone();
            } else if ops.len() == 1 && ops[0].typ == OP_MEM {
                dst = n - 1;
                a = self.fpu[pos(self.fpu.len(), dst)].clone();
                b = self.opnd(k, &ops[0], esp, ebp);
            } else if ops.len() == 1 && base != m {
                let d = self.st(&ops[0]) as i64;
                dst = d;
                a = self.fpu[d as usize].clone();
                b = self.fpu[pos(self.fpu.len(), n - 1)].clone();
            } else if ops.len() == 1 {
                let sr = self.st(&ops[0]);
                dst = n - 1;
                a = self.fpu[pos(self.fpu.len(), dst)].clone();
                b = self.fpu[sr].clone();
            } else {
                let d = self.st(&ops[0]);
                let sr = self.st(&ops[1]);
                dst = d as i64;
                a = self.fpu[d].clone();
                b = self.fpu[sr].clone();
            }
            if dst < 0 {
                unsup("x87 stack underflow");
            }
            let (mut op, mut a, mut b) = (op0, a, b);
            if op == "subr" || op == "divr" {
                op = if op == "subr" { "sub" } else { "OPDIV" };
                std::mem::swap(&mut a, &mut b);
            }
            let t = self.temp(if a.ends_with(f8) || b.ends_with(f8) { f8 } else { f4 });
            self.emit(k, op, vec![t.clone()], vec![a, b], "");
            let p = pos(self.fpu.len(), dst);
            self.fpu[p] = t;
            if m.ends_with('p') && base != m {
                pop(&mut self.fpu);
            }
            return;
        }
        if m == "fsqrt" || m == "fabs" {
            let f = format!("?__lift_{}@@YAXXZ", &m[1..]);
            let t = self.temp(f8);
            let x = self.fpu[pos(self.fpu.len(), -1)].clone();
            self.emit(k, "OPCALL", vec![t.clone()], vec![format!("{}:1004", f), x], &format!("s0={}", f));
            *self.fpu.last_mut().unwrap() = t;
            return;
        }
        if m == "fchs" {
            let t = self.temp(f4);
            let x = self.fpu[pos(self.fpu.len(), -1)].clone();
            self.emit(k, "neg", vec![t.clone()], vec![x], "");
            *self.fpu.last_mut().unwrap() = t;
            return;
        }
        if m == "fxch" {
            let j = if !ops.is_empty() { self.st(ops.last().unwrap()) as i64 } else { n - 2 };
            let jp = pos(self.fpu.len(), j);
            let lp = pos(self.fpu.len(), -1);
            let (vj, vl) = (self.fpu[jp].clone(), self.fpu[lp].clone());
            self.fpu[lp] = vj;
            self.fpu[jp] = vl;
            return;
        }
        if matches!(m, "fcom" | "fcomp" | "fcompp" | "fucom" | "fucomp" | "fucompp") {
            if self.fpu.is_empty() {
                unsup("x87 stack underflow");
            }
            let other = if !ops.is_empty() && ops[0].typ == OP_MEM {
                self.opnd(k, &ops[0], esp, ebp)
            } else if !ops.is_empty() {
                self.fpu[self.st(&ops[0])].clone()
            } else {
                self.fpu[pos(self.fpu.len(), -2)].clone()
            };
            self.fcmp = Some((self.fpu.last().unwrap().clone(), other));
            let np = if m.ends_with("pp") { 2 } else if m.ends_with('p') { 1 } else { 0 };
            for _ in 0..np {
                pop(&mut self.fpu);
            }
            return;
        }
        if matches!(m, "fnstsw" | "fstsw" | "wait" | "fwait") {
            return;
        }
        if m == "fistp" && !ops.is_empty() && ops[0].typ == OP_MEM && ops[0].size == 8 &&
            std::env::var("C2_BUILD").unwrap_or_default().starts_with("15") {
            if self.fpu.is_empty() {
                unsup("x87 stack underflow");
            }
            let x = pop(&mut self.fpu);
            let a = self.temp(f4);
            self.emit(k, "OPARG", vec![a.clone()], vec![x], "");
            let f = "?__lift_X87RoundToInt64@@YAXXZ";
            let d = self.dst(k, &ops[0], esp, ebp);
            self.emit(k, "OPCALL", vec![d], vec![format!("{}:1004", f), a], &format!("s0={}", f));
            return;
        }
        unsup(format!("x87 {}", m))
    }

    /// `lea d, [b + i*s + D]` as IL arithmetic.
    fn lea(&mut self, k: usize, ops: &[Op], esp: i64, ebp: Option<i64>) {
        let d = self.dst(k, &ops[0], esp, ebp);
        let m = &ops[1].mem;
        let base = self.rno(m.base);
        let idx = self.rno(m.index);
        if (base == Some("esp") && idx.is_none()) || (base == Some("ebp") && idx.is_none() && ebp.is_some()) {
            let slot = self.frame_name((if base == Some("esp") { esp } else { ebp.unwrap() }) + m.disp, "1004");
            self.emit(k, "OPASSIGN", vec![d], vec![slot], "s0=&");
            return;
        }
        let shift = |sc: i32| -> i64 {
            match sc {
                2 => 1,
                4 => 2,
                8 => 3,
                _ => raise("KeyError", sc.to_string()),
            }
        };
        if let Some(ix) = idx {
            if base == Some("esp") || (base == Some("ebp") && ebp.is_some()) {
                let o = (if base == Some("esp") { esp } else { ebp.unwrap() }) + m.disp;
                if o >= 0 {
                    unsup("an indexed argument");
                }
                let t = self.temp("1004");
                let fname = self.frame_name(o, "1004");
                self.emit(k, "OPASSIGN", vec![t.clone()], vec![fname], "s0=&");
                self.indexed.entry(o).or_insert(m.scale as i64);
                let mut iv = format!("{}:1004", self.var_read(k, full(ix)));
                if m.scale > 1 {
                    let t2 = self.temp("1004");
                    self.emit(k, "shl", vec![t2.clone()], vec![iv, format!("{}:1004", shift(m.scale))], "");
                    iv = t2;
                }
                self.emit(k, "add", vec![d], vec![t, iv], "");
                return;
            }
        }
        let mut terms: Vec<String> = vec![];
        if let Some(b) = base {
            terms.push(format!("{}:1004", self.var_read(k, full(b))));
        }
        if let Some(ix) = idx {
            let mut iv = format!("{}:1004", self.var_read(k, full(ix)));
            if m.scale > 1 {
                let t = self.temp("1004");
                let sh = shift(m.scale);
                let dk = self.reach_defs.get(&(k, full(ix))).filter(|ds| ds.len() == 1).and_then(|ds| ds.iter().next().unwrap().idx());
                let ins = self.ins.clone();
                if dk.map_or(false, |dk| matches!(ins[dk].mnemonic.as_str(), "sar" | "shr") && ins[dk].operands[1].typ == OP_IMM &&
                    ins[dk].operands[1].imm == sh) {
                    self.emit(k, "OPMUL", vec![t.clone()], vec![iv, format!("{}:1004", m.scale)], "");
                } else {
                    self.emit(k, "shl", vec![t.clone()], vec![iv, format!("{}:1004", sh)], "");
                }
                iv = t;
            }
            terms.push(iv);
        }
        if m.disp != 0 {
            let v = m.disp & 0xFFFFFFFF;
            let i = &self.ins[k];
            let off = i.address + i.size - 4 - self.va;
            if self.mask.as_ref().map_or(false, |mk| mk.contains(&off)) && i.disp_size == 4 && 0x400000 <= v && v < 0x7fffffff {
                terms.push(format!("?ga_{:08x}@@3HA:1004", v));
            } else {
                terms.push(format!("{}:1004", m.disp));
            }
        }
        if terms.is_empty() {
            terms = vec![s("0:1004")];
        }
        if terms.len() == 1 {
            self.emit(k, "OPASSIGN", vec![d], terms, "");
            return;
        }
        let mut acc = terms[0].clone();
        let nt = terms.len();
        for (n, t) in terms[1..].iter().enumerate() {
            let out = if n == nt - 2 { d.clone() } else { self.temp("1004") };
            self.emit(k, "add", vec![out.clone()], vec![acc, t.clone()], "");
            acc = out;
        }
    }
}

/// `%x` of a Python int (negative: "-1f").
fn pyx(v: i64) -> String {
    if v < 0 { format!("-{:x}", -(v as i128)) } else { format!("{:x}", v) }
}
