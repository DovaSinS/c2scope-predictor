// c2force: the C from "c2force (docs/c2/c2force.md, ticket T32)" to force_scratch, plus the c2force cfg directives
// (install_force) and the points' setup (install_points) that the C's install() holds inline. include!d by lib.rs.
// The C's long comments are not repeated: read DLL_SRC beside this.

/* `# c2force <n> ...` comment lines; directives from %C2FORCE% (read when the cfg has an `fpoint` line) */
const MAXFD: usize = 512;
#[repr(C)]
struct FDir { n: i32, func: [u8; FNMAX], var: [u8; VNMAX], nth: i32, reg: i32, seen: i32, rgs: [u8; 16] }   /* rgs: REG as written (x64) */
static mut fdir: [FDir; MAXFD] = unsafe { core::mem::zeroed() };
static mut nfdir: i32 = 0;
static mut nfreg: i32 = 0;
static mut FHOOKID: i32 = -1;
static mut FHOOK: i32 = -1;
static mut nfbest: i32 = 0;
#[repr(C)]
#[derive(Clone, Copy)]
struct FLoc { kind: i32, reg: i32, off: i32 }      /* kind 0 register (regn index), 1 stack word, 2 [reg+off] */
const FLOC0: FLoc = FLoc { kind: 0, reg: 0, off: 0 };
static mut fgr: FLoc = FLOC0;
static mut fbest: [FLoc; 4] = [FLOC0; 4];
static mut REGAVAIL: DWORD = 0;
static FREGN: [&[u8]; 9] = [b"noreg\0", b"eax\0", b"ecx\0", b"edx\0", b"ebx\0", b"esp\0", b"ebp\0", b"esi\0", b"edi\0"];
static mut fregx: [u8; 16] = [0; 16];   /* C: char x[8], which "r%x" of a negative or 8-digit r overflows */
/* C: one static buffer, so two fregname() of xmm / r.. in one out() print the same text; MSVC evaluates the
 * arguments right to left, so the callers here call them right to left too. */
unsafe fn fregname(r: i32) -> *const u8 {
    if r >= 0 && r <= 8 { return FREGN[r as usize].as_ptr(); }
    if r >= 0x54 && r <= 0x5b { sprintf(fregx.as_mut_ptr(), z!("xmm%d"), r - 0x54); return fregx.as_ptr(); }
    sprintf(fregx.as_mut_ptr(), z!("r%x"), r);
    fregx.as_ptr()
}
unsafe fn fregnum(s: *const u8) -> i32 {
    for i in 1..=8 { if eq(s, fregname(i)) { return i; } }
    if strncmp(s, z!("xmm"), 3) == 0 && *s.add(3) >= b'0' && *s.add(3) <= b'7' && *s.add(4) == 0 { return 0x54 + (*s.add(3) - b'0') as i32; }
    -1
}
unsafe fn floc(t: *const u8, l: *mut FLoc) -> bool {
    let mut e: *mut u8 = null_mut();
    *l = FLOC0;
    if *t == b's' && (*t.add(1)).is_ascii_digit() { (*l).kind = 1; (*l).off = strtol(t.add(1), &mut e, 0); return true; }
    let mut i = 0;
    while i < 8 { if strncmp(t, regn[i].as_ptr(), 3) == 0 { break; } i += 1; }
    if i == 8 { return false; }
    (*l).reg = i as i32;
    if *t.add(3) == b'+' || *t.add(3) == b'-' { (*l).kind = 2; (*l).off = strtol(t.add(3), &mut e, 16); }
    true
}
unsafe fn flocp(l: *const FLoc, r: *mut Regs, stk: *mut u32) -> *mut u32 {
    let l = &*l;
    if l.kind == 0 { return regp(r, l.reg); }
    if l.kind == 1 { return (stk as u32 + 4 * l.off as u32) as *mut u32; }
    (*regp(r, l.reg) + l.off as u32) as *mut u32
}
unsafe fn cstrip(line: *mut u8) {                  /* a comment starts with '#' after a blank */
    let mut h = strchr(line, b'#' as i32);
    while !h.is_null() {
        if h > line && (*h.sub(1) == b' ' || *h.sub(1) == b'\t') { *h = 0; break; }
        h = strchr(h.add(1), b'#' as i32);
    }
}
static mut fload_line: [u8; 32768] = [0; 32768];   /* a corder line of 256 names (M&B 0x49fa10: 111) */
unsafe fn fload() {
    let line = fload_line.as_mut_ptr();
    let mut path = [0u8; 260];
    let mut fn_ = [0u8; FNMAX];
    let mut var = [0u8; VNMAX];
    let mut rg = [0u8; 16];
    let mut kw = [0u8; 16];
    if GetEnvironmentVariableA(z!("C2FORCE"), path.as_mut_ptr(), 260) == 0 { out!("# c2force none\n"); return; }
    let fp = fopen(path.as_ptr(), z!("r"));
    if fp.is_null() { out!("# c2force nofile\n"); return; }
    while !fgets(line, 32768, fp).is_null() {
        let mut c = strchr(line, b'#' as i32);
        if strchr(line, b'\n' as i32).is_null() && feof(fp) == 0 {   /* longer than the buffer: one bad line */
            loop { let ch = fgetc(fp); if ch == -1 || ch == b'\n' as i32 { break; } }
            out!("# c2force %d bad (a line longer than %d characters)\n", nfdir, 32767); nfdir += 1; continue;
        }
        if sscanf(line, z!("%15s"), kw.as_mut_ptr()) != 1 || kw[0] == b'#' { continue; }
        let k = kw.as_ptr();
        if eq(k, z!("inline")) || eq(k, z!("inlinelog")) { inload(line, nfdir); nfdir += 1; continue; }   /* its own limits */
        {   /* FUNC (the second word) longer than FNMAX - 1, or a later word longer than VNMAX - 1: one bad line */
            let ws = z!(" \t");
            let wsn = z!(" \t\r\n");
            let mut w: *const u8 = line.add(strspn(line, ws));
            w = w.add(strcspn(w, wsn));
            w = w.add(strspn(w, ws));
            if strcspn(w, wsn) > FNMAX - 1 {
                out!("# c2force %d bad (FUNC longer than %d characters)\n", nfdir, FNMAX as i32 - 1); nfdir += 1; continue;
            }
            w = w.add(strcspn(w, wsn));
            loop {
                w = w.add(strspn(w, wsn));
                if !(*w != 0 && *w != b'#') { break; }
                if strcspn(w, wsn) > VNMAX - 1 { break; }
                w = w.add(strcspn(w, wsn));
            }
            if *w != 0 && *w != b'#' {
                out!("# c2force %d bad (a VAR longer than %d characters)\n", nfdir, VNMAX as i32 - 1); nfdir += 1; continue;
            }
        }
        if eq(k, z!("slot")) { fsload(line, nfdir); nfdir += 1; continue; }   /* T32 M2 */
        if eq(k, z!("corder")) || eq(k, z!("cwidth")) || eq(k, z!("pad")) { fkload(line, nfdir); nfdir += 1; continue; }
        if eq(k, z!("csplit")) || eq(k, z!("cjoin")) { feload(line, nfdir); nfdir += 1; continue; }
        if eq(k, z!("order")) || eq(k, z!("hold")) { foload(line, nfdir); nfdir += 1; continue; }  /* T32 M4 */
        if eq(k, z!("scratch")) { fcload(line, nfdir); nfdir += 1; continue; }
        if eq(k, z!("swap")) { fwload(line, nfdir); nfdir += 1; continue; }
        if eq(k, z!("fpreg")) { ffload(line, nfdir); nfdir += 1; continue; }
        if eq(k, z!("spill")) || eq(k, z!("unspill")) { fbload(line, nfdir); nfdir += 1; continue; }
        if eq(k, z!("prio")) { prload(line, nfdir); nfdir += 1; continue; }
        if eq(k, z!("riscify")) { rgload(line, nfdir); nfdir += 1; continue; }
        if eq(k, z!("tailmerge")) || eq(k, z!("codemotion")) || eq(k, z!("blockmove")) || eq(k, z!("headmerge"))
            || eq(k, z!("ftail")) || eq(k, z!("crossjump")) || eq(k, z!("flowlog")) {
            flload(line, nfdir); nfdir += 1; continue;
        }
        if !eq(k, z!("reg")) { strtok(line, z!("\r\n")); out!("# c2force %d unsupported %s\n", nfdir, line); nfdir += 1; continue; }
        let mut h = if !c.is_null() && c > line { c } else { null_mut() };   /* '#k' after VAR is not a comment */
        while !h.is_null() && !(h > line && (*h.sub(1) == b' ' || *h.sub(1) == b'\t')) { h = strchr(h.add(1), b'#' as i32); }
        if !h.is_null() { *h = 0; }
        if nfreg as usize >= MAXFD { out!("# c2force %d bad (too many reg lines: at most %d)\n", nfdir, MAXFD as i32); nfdir += 1; continue; }
        if sscanf(line, z!("reg %1023s %255s %15s"), fn_.as_mut_ptr(), var.as_mut_ptr(), rg.as_mut_ptr()) != 3 { out!("# c2force %d bad\n", nfdir); nfdir += 1; continue; }
        let d = &mut fdir[nfreg as usize];
        nfreg += 1;
        *d = core::mem::zeroed();
        d.n = nfdir;
        strcpy(d.func.as_mut_ptr(), fn_.as_ptr());
        c = strchr(var.as_ptr(), b'#' as i32);
        if !c.is_null() { *c = 0; d.nth = atoi(c.add(1)); }
        strcpy(d.var.as_mut_ptr(), var.as_ptr());
        d.reg = fregnum(rg.as_ptr());
        strncpy(d.rgs.as_mut_ptr(), rg.as_ptr(), 15);
        out!("# c2force %d directive reg %s %s %d %s\n", nfdir, d.func.as_ptr(), d.var.as_ptr(), d.nth,
             if d.reg < 0 { d.rgs.as_ptr() } else { fregname(d.reg) });
        nfdir += 1;
    }
    fclose(fp);
}
unsafe fn fcurname(nm: *mut u8, max: i32) -> i32 {
    let (mut f, mut s, mut n) = (0u32, 0u32, 0u32);
    let mut m = 0i32;
    *nm = 0;
    if !readd(curfuncp(), &mut f) || f == 0 || !readd(f, &mut s) || s == 0 || !readd(s + CFNAME as u32, &mut n) || n == 0 { return 0; }
    while m < max - 1 && readd(n + m as u32, &mut f) && { *nm.add(m as usize) = f as u8; f as u8 != 0 } { m += 1; }
    *nm.add(m as usize) = 0;
    if m == max - 1 && readd(n + m as u32, &mut f) && f as u8 != 0 { *nm = 0; return 0; }   /* longer than nm: no directive's */
    m
}
unsafe fn fgrname(gr: DWORD, nm: *mut u8, max: i32) {   /* the `regs` row name: symbol name without one leading '_' */
    let sym = rd(gr);
    let rec = rd(sym);
    let sp = if rec != 0 { rd(rec + 4) } else { 0 };
    let key = rd(sym + 0x1c);
    let k = rb(sym + 4);
    let mut s = [0u8; VNMAX];
    if sp != 0 { rstr(sp, s.as_mut_ptr(), VNMAX as i32); }
    if s[0] != 0 { strncpy(nm, if s[0] == b'_' { s.as_ptr().add(1) } else { s.as_ptr() }, (max - 1) as usize); *nm.add(max as usize - 1) = 0; return; }
    if k == 3 { snp!(nm, max, "t%lu", key); }
    else if k == 4 { snp!(nm, max, "local%lu", key); }
    else if k == 5 { snp!(nm, max, "param%lu", key); }
    else if k == 0xd { snp!(nm, max, "imm%lu", key); }
    else { snp!(nm, max, "k%d_%lu", k as i32, key); }
    *nm.add(max as usize - 1) = 0;
}
unsafe fn fgrkname(gr: DWORD, nm: *mut u8, max: i32) -> bool {   /* an immediate candidate's `k<value>` */
    let sym = rd(gr);
    let leaf_ = if sym != 0 && rb(sym + 4) == 0xd { rd(sym + 0x28) } else { 0 };
    if leaf_ == 0 || rb(leaf_ + 8) != 7 { return false; }
    snp!(nm, max, "k%ld", rd(leaf_ + 0x18) as i32);
    *nm.add(max as usize - 1) = 0;
    true
}
unsafe fn fgrfield(gr: DWORD, nm: *mut u8, max: i32) -> bool {   /* an aggregate field's web: `VAR+OFF` */
    let sym = rd(gr);
    let base = if sym != 0 { rd(sym + 8) } else { 0 };
    let rec = if base != 0 { rd(base) } else { 0 };
    let sp = if rec != 0 { rd(rec + 4) } else { 0 };
    let mut s = [0u8; VNMAX];
    if sym == 0 || rd(sym) != 0 || base == 0 || base == sym || sp == 0 { return false; }
    rstr(sp, s.as_mut_ptr(), VNMAX as i32);
    if s[0] == 0 { return false; }
    snp!(nm, max, "%s+%d", if s[0] == b'_' { s.as_ptr().add(1) } else { s.as_ptr() }, rd(sym + 0x24) as i32 - rd(base + 0x24) as i32);
    *nm.add(max as usize - 1) = 0;
    true
}
unsafe fn favail(gr: DWORD, reg: i32) -> i32 {      /* 1 if reg is in the web's avail SBV (+0x20), 0 if not, -1 unreadable */
    let h = rd(gr + 0x20);
    let mut x = if h != 0 { rd(h) } else { 0 };
    let mut n = 0;
    if h == 0 { return -1; }
    while x != 0 && pinc!(n, 4096) {
        let base = rd(x);
        if GSBV32 != 0 {
            if base == (reg & !31) as DWORD { return (rd(x + 8) >> (reg & 31) & 1) as i32; }
            x = rd(x + 4);
        } else {
            if base == (reg & !63) as DWORD {
                return (if (reg & 63) < 32 { rd(x + 4) >> (reg & 31) & 1 } else { rd(x + 8) >> (reg & 31) & 1 }) as i32;
            }
            x = rd(x + 0xc);
        }
    }
    0
}
unsafe fn favailtxt(gr: DWORD, t: *mut u8, max: i32) {
    let mut m = 0i32;
    *t = 0;
    let mut r = 1;
    while r <= 0x5b && m < max - 8 {
        if (r <= 8 || r >= 0x54) && favail(gr, r) == 1 {
            m += sprintf(t.add(m as usize), if m != 0 { z!(",%s") } else { z!("%s") }, fregname(r));
        }
        r += 1;
    }
    if m == 0 { strcpy(t, z!("-")); }
}
fn fclass(r: i32) -> i32 { if r >= 1 && r <= 8 { 0 } else if r >= 0x54 && r <= 0x5b { 6 } else { -1 } }
unsafe fn force_reg(r: *mut Regs, stk: *mut u32) {
    let mut fn_ = [0u8; 1024];
    let mut var = [0u8; VNMAX];
    let mut kvar = [0u8; 40];
    let mut av = [0u8; 160];
    let mut gr: DWORD = 0;
    let mut bestw: DWORD = 0;
    let mut done = false;
    if nfreg == 0 { return; }
    if fcurname(fn_.as_mut_ptr(), 1024) == 0 { return; }
    if !readd(flocp(&fgr, r, stk) as DWORD, &mut gr) || gr == 0 { return; }
    let bp = flocp(&fbest[0], r, stk);
    if !readd(bp as DWORD, &mut bestw) { return; }
    let best = bestw as i32;
    fgrname(gr, var.as_mut_ptr(), VNMAX as i32);
    let isk = fgrkname(gr, kvar.as_mut_ptr(), 40);   /* a constant's web answers to imm<key> (every constant) and k<value> */
    let id = rd(gr + 0x1c);
    let fnp = fn_.as_ptr();
    for pass in 0..2 {                             /* FPICKS: a line's own #k first, then a plain line */
        if done { break; }
        for i in 0..nfreg as usize {
            let d = &mut fdir[i];
            let mut why: *const u8 = null();
            if d.var[0] == 0 || (!eq(d.var.as_ptr(), var.as_ptr()) && !(isk && eq(d.var.as_ptr(), kvar.as_ptr()))) { continue; }
            let lv = if isk && eq(d.var.as_ptr(), kvar.as_ptr()) { kvar.as_ptr() } else { var.as_ptr() };   /* logged under the name the directive gave */
            if !fmine(d.func.as_ptr(), fnp) { continue; }
            if pass == 0 { d.seen += 1; }   /* every line of the name counts each sighting (FPICKS) */
            if done || !fpicks(d.nth, d.seen, pass) { continue; }
            done = true;
            favailtxt(gr, av.as_mut_ptr(), 160);
            let fl5 = rb(gr + 5);
            if d.reg < 0 { why = z!("unknown-register"); }
            else if favail(gr, best) != 1 { why = z!("layout (the pick is not in the avail set as read: wrong build offsets?)"); }
            else if d.reg == best {
                out!("# c2force %d same %s %s web %lx gr %lx #%d %s avail %s\n", d.n, fnp, lv, id, gr, d.seen, fregname(best), av.as_ptr());
                continue;
            }
            else if fclass(d.reg) != fclass(best) { why = z!("class (another register class than the web's)"); }
            else if d.reg == 5 { why = z!("reserved (esp)"); }
            else if fclass(d.reg) == 0 && REGAVAIL != 0 && rd(REGAVAIL + delta + 4 * d.reg as u32) == 0 {
                why = z!("reserved (not available in this function: ebx kept for the aligned frame / EH, or ebp the frame pointer)");
            }
            else if (fl5 & 0x80) != 0 && (d.reg == 6 || d.reg == 7 || d.reg == 8) { why = z!("byte (the web needs a byte register: eax ebx ecx edx only)"); }
            else if favail(gr, d.reg) != 1 { why = z!("interferes (not in the web's avail set: a coloured neighbour, a call or a fixed register holds it)"); }
            if !why.is_null() {
                let b = if d.reg < 0 { z!("?") } else { fregname(d.reg) };
                let a = fregname(best);
                out!("# c2force %d refused %s %s web %lx gr %lx #%d %s want %s avail %s fl5 %x: %s\n", d.n, fnp, lv, id, gr, d.seen,
                     a, b, av.as_ptr(), fl5 as i32, why);
                continue;
            }
            for k in 0..nfbest as usize { st(flocp(&fbest[k], r, stk), d.reg as DWORD); }
            let b = fregname(d.reg);
            let a = fregname(best);
            out!("# c2force %d applied %s %s web %lx gr %lx #%d %s -> %s avail %s\n", d.n, fnp, lv, id, gr, d.seen, a, b, av.as_ptr());
        }
    }
}

/* c2force on x64 (cl 17.00 NColor; docs/c2/c2force.md "x64"): see the C's comment. */
static mut FX64: i32 = 0;
static mut fxl: [FLoc; 8] = [FLOC0; 8];   /* P, full, L, R, use, first, last, fullmem */
static mut FXFFO: DWORD = 0;
static mut FXCOV: DWORD = 0;
static mut FXATTR: DWORD = 0;
static mut FXPHYS: DWORD = 0;
static mut FXINIT: DWORD = 0;
static mut FXBEST: DWORD = 0;
static mut fxnr: FLoc = FLOC0;
type FxBest = unsafe extern "fastcall" fn(DWORD, DWORD, DWORD, DWORD, DWORD, DWORD) -> DWORD;
type FxFfo = unsafe extern "fastcall" fn(DWORD, DWORD, DWORD) -> DWORD;
type FxCov = unsafe extern "fastcall" fn(DWORD, DWORD, DWORD, DWORD) -> i32;
static fxnames: [&[u8]; 16] = [b"rax\0", b"rcx\0", b"rdx\0", b"rbx\0", b"rsp\0", b"rbp\0", b"rsi\0", b"rdi\0",
                               b"r8\0", b"r9\0", b"r10\0", b"r11\0", b"r12\0", b"r13\0", b"r14\0", b"r15\0"];
unsafe fn fxidx(s: *const u8) -> i32 {   /* rax..r15 -> 0..15, xmm0..xmm15 -> 0x100 + n, else -1 */
    let mut e: *mut u8 = null_mut();
    for i in 0..16 { if eq(s, fxnames[i].as_ptr()) { return i as i32; } }
    if strncmp(s, z!("xmm"), 3) == 0 && (*s.add(3)).is_ascii_digit() {
        let i = strtol(s.add(3), &mut e, 10);
        if *e == 0 && i < 16 { return 0x100 + i; }
    }
    -1
}
unsafe fn fxrn(n: i32, t: *mut u8, max: i32) {   /* c2's name of register number n (_RegName) */
    let mut p: DWORD = 0;
    *t = 0;
    if n > 0 && REGNAME != 0 { readd(REGNAME + delta + 4 * n as u32, &mut p); }
    if p == 0 || rstr(p, t, max) == 0 { snp!(t, max, "r#%d", n); }
    *t.add(max as usize - 1) = 0;
}
unsafe fn fxsbv(bv: DWORD, n: i32) -> i32 {   /* bit n of a sparse BV {head, pool}; nodes {base, low, high, next} */
    let mut x = if bv != 0 { rd(bv) } else { 0 };
    let mut k = 0;
    while x != 0 && pinc!(k, 4096) {
        if rd(x) == (n & !63) as DWORD { return ((if (n & 63) < 32 { rd(x + 4) } else { rd(x + 8) }) >> (n & 31) & 1) as i32; }
        x = rd(x + 0xc);
    }
    0
}
unsafe fn fxavail(use_: DWORD, fam: i32, t: *mut u8, max: i32) {   /* the useable registers of the pick's family */
    let mut m = 0i32;
    let mut nm = [0u8; 16];
    *t = 0;
    let mut k = 0;
    while fam != 0 && k < 16 && m < max - 16 {
        if fxsbv(use_, fam + k) != 0 {
            fxrn(fam + k, nm.as_mut_ptr(), 16);
            m += sprintf(t.add(m as usize), if m != 0 { z!(",%s") } else { z!("%s") }, nm.as_ptr());
        }
        k += 1;
    }
    if m == 0 { strcpy(t, z!("-")); }
}
static mut fxnode: [DWORD; 4] = [0; 4];
static mut fxbv: [DWORD; 2] = [0; 2];
unsafe fn force_ncol(r: *mut Regs, stk: *mut u32) {
    let mut fn_ = [0u8; 1024];
    let mut var = [0u8; VNMAX];
    let mut base = [0u8; VNMAX];
    let mut av = [0u8; 300];
    let mut had = [0u8; 16];
    let mut want = [0u8; 16];
    let mut why = [0u8; 240];
    let mut pf: DWORD = 0;
    let mut done = false;
    if nfreg == 0 || fcurname(fn_.as_mut_ptr(), 1024) == 0 { return; }
    let fnp = fn_.as_ptr();
    let P = ld(flocp(&fxl[0], r, stk));
    let L = ld(flocp(&fxl[2], r, stk));
    let R = ld(flocp(&fxl[3], r, stk));
    let use_ = ld(flocp(&fxl[4], r, stk));
    let first = ld(flocp(&fxl[5], r, stk));
    let last = ld(flocp(&fxl[6], r, stk));
    let sym = rd(L + 4);
    let x = if sym != 0 { rd(sym + 4) } else { 0 };
    let np = if x != 0 { rd(x + 4) } else { 0 };
    var[0] = 0;
    if np != 0 { rstr(np, var.as_mut_ptr(), VNMAX as i32); }
    if var[0] == 0 || eq(var.as_ptr(), z!("?")) { snpp!(var.as_mut_ptr(), VNMAX, if rb(sym + 8) == 3 { z!("t%lu") } else { z!("s%lu") }, rd(sym + 0x20)); }
    var[VNMAX - 1] = 0;
    strcpy(base.as_mut_ptr(), var.as_ptr());     /* c2ncol's basename: p$1 -> p */
    let mut n = strlen(base.as_ptr()) as i32;
    while n > 0 && base[n as usize - 1].is_ascii_digit() { n -= 1; }
    if n > 0 && n < strlen(base.as_ptr()) as i32 && base[n as usize - 1] == b'$' { base[n as usize - 1] = 0; }
    let tls = tlsblock();
    let web = if tls != 0 && rd(tls + 0xf640) != 0 { (L - rd(tls + 0xf640)) / 0x5c } else { 0 };
    let pick = if P != 0 { rd(P + 0x20) as i32 } else { 0 };
    let fam = if pick >= 1 && pick <= 64 { ((pick - 1) & !15) + 1 } else if pick >= 112 && pick <= 351 { 112 + ((pick - 112) & !15) } else { 0 };
    for pass in 0..2 {                             /* FPICKS: a line's own #k first, then a plain line */
        if done { break; }
        for i in 0..nfreg as usize {
            let d = &mut fdir[i];
            let mut w: *const u8 = null();
            if d.var[0] == 0 || (!eq(d.var.as_ptr(), var.as_ptr()) && (!strchr(d.var.as_ptr(), b'$' as i32).is_null() || !eq(d.var.as_ptr(), base.as_ptr()))) { continue; }
            if !fmine(d.func.as_ptr(), fnp) { continue; }
            if pass == 0 { d.seen += 1; }
            if done || !fpicks(d.nth, d.seen, pass) { continue; }
            done = true;
            let idx = fxidx(d.rgs.as_ptr());
            fxrn(pick, had.as_mut_ptr(), 16);
            fxavail(use_, fam, av.as_mut_ptr(), 300);
            strncpy(want.as_mut_ptr(), d.rgs.as_ptr(), 15); want[15] = 0;
            if idx < 0 { w = z!("unknown-register (want rax..r15 or xmm0..xmm15)"); }
            else if P == 0 { w = z!("noreg (NColDeterminePhysregAvail found no register for this region: nothing to replace)"); }
            else if tls == 0 || FXPHYS == 0 || P != rd(tls + FXPHYS) + pick as DWORD * 0x64 || fxsbv(use_, pick) == 0 {
                w = z!("layout (c2's pick does not read as a physreg of the region's useable set: wrong build offsets?)");
            }
            else if fam == 0 { w = z!("class (c2's pick is in no register family c2force knows)"); }
            else if (idx >= 0x100) != (fam >= 112) { w = z!("class (another register class than the candidate's)"); }
            if w.is_null() {
                let fnum = fam + (idx & 15);
                fxrn(fnum, want.as_mut_ptr(), 16);
                if fnum == pick {
                    out!("# c2force %d same %s %s web %lx gr %lx #%d %s avail %s tup %lx %lx\n", d.n, fnp, var.as_ptr(), web, L, d.seen,
                         had.as_ptr(), av.as_ptr(), first, last);
                    continue;
                }
                if fam < 112 && (idx == 4 || (FXATTR != 0 && (rd(FXATTR + delta + 4 * fnum as u32) & 2) != 0)) {
                    w = z!("reserved (rsp: not allocatable)");
                }
                else if fam < 112 && FXINIT != 0 && tls != 0 && fxsbv(rd(tls + FXINIT), 1 + idx) == 0 {
                    w = z!("reserved (not in this function's int registers: rbp as the frame pointer)");
                }
                else if fxsbv(use_, fnum) == 0 {
                    w = z!("trimmed (not in the region's useable set: one of its instructions cannot take it, e.g. r13 in a funclet)");
                }
                else if tls == 0 || FXFFO == 0 || FXCOV == 0 || FXPHYS == 0 { w = z!("layout (no TLS block or no coverage functions)"); }
                else {
                    pf = rd(tls + FXPHYS) + fnum as DWORD * 0x64;
                    if rd(pf + 0x20) != fnum as DWORD { w = z!("layout (the physreg table does not read as such: wrong build offsets?)"); }
                    else {
                        let ffo: FxFfo = core::mem::transmute((FXFFO + delta) as usize);
                        let cov: FxCov = core::mem::transmute((FXCOV + delta) as usize);
                        let rr = ffo(pf, first, last);
                        if rr == 0 || cov(rd(R + 0x10), rr, L, pf) == 0 {
                            let full = ld(flocp(&fxl[1], r, stk));
                            snp!(why.as_mut_ptr(), 240, "interferes (%s is not available over the whole region %lx..%lx: a call, a fixed register or a candidate allocated before holds it there%s)",
                                 want.as_ptr(), first, last,
                                 if full != 0 { z!("; c2 found a full cover, so it never takes a partial one") } else { z!("") });
                            why[239] = 0;
                            w = why.as_ptr();
                            if full == 0 && FXBEST != 0 {
                                /* c2's own pick is a partial cover: BestCoverage again, its useable set REG alone */
                                let mut nr: DWORD = 0;
                                fxnode[0] = fnum as DWORD & !63u32; fxnode[1] = 0; fxnode[2] = 0; fxnode[3] = 0;
                                fxnode[if (fnum & 63) < 32 { 1 } else { 2 }] = 1u32 << (fnum & 31);
                                fxbv[0] = fxnode.as_ptr() as DWORD; fxbv[1] = rd(use_ + 4);
                                let bestf: FxBest = core::mem::transmute((FXBEST + delta) as usize);
                                let got = bestf(L, R, fxbv.as_ptr() as DWORD, first, last, &mut nr as *mut DWORD as DWORD);
                                if got == pf && nr > 0 {
                                    st(flocp(&fxl[0], r, stk), pf);            /* fullCover stays 0: PCR's partial path */
                                    st(flocp(&fxnr, r, stk), nr);
                                    out!("# c2force %d applied %s %s web %lx gr %lx #%d %s -> %s avail %s tup %lx %lx: partial (%lu ranges; c2's pick was a partial cover too)\n",
                                         d.n, fnp, var.as_ptr(), web, L, d.seen, had.as_ptr(), want.as_ptr(), av.as_ptr(), first, last, nr);
                                    continue;
                                }
                                snp!(why.as_mut_ptr(), 240, "interferes (%s covers no part of the region %lx..%lx that NColBestCoverage would take: c2's pick is a partial cover, and %s scores none)",
                                     want.as_ptr(), first, last, want.as_ptr());
                                why[239] = 0;
                            }
                        }
                    }
                }
            }
            if !w.is_null() {
                out!("# c2force %d refused %s %s web %lx gr %lx #%d %s want %s avail %s tup %lx %lx: %s\n", d.n, fnp, var.as_ptr(), web, L,
                     d.seen, had.as_ptr(), want.as_ptr(), av.as_ptr(), first, last, w);
                continue;
            }
            st(flocp(&fxl[0], r, stk), pf);
            st(flocp(&fxl[1], r, stk), 1);
            st(flocp(&fxl[7], r, stk), 1);
            out!("# c2force %d applied %s %s web %lx gr %lx #%d %s -> %s avail %s tup %lx %lx\n", d.n, fnp, var.as_ptr(), web, L, d.seen,
                 had.as_ptr(), want.as_ptr(), av.as_ptr(), first, last);
        }
    }
}

/* c2force slots (ticket T32 M2, docs/c2/c2force.md "Slots"): see the C's comment. */
const MAXFS: usize = 2048;          /* M&B 0x49fa10: 733 slot lines */
#[repr(C)]
struct FSDir { n: i32, func: [u8; FNMAX], var: [u8; VNMAX], idx: i32, off: i32, seen: i32, home: i32 }
static mut fsdir: [FSDir; MAXFS] = unsafe { core::mem::zeroed() };
static mut nfsdir: i32 = 0;
static mut FS_SSR: i32 = 0;
static mut FS_KIND: i32 = 4;
static mut FS_TNUM: i32 = 0x1c;
static mut FS_TOFF: i32 = 0x28;
static mut FS_SIZE: i32 = 0x20;
static mut FS_ACODE: i32 = 0x2c;
static mut FS_FL6: i32 = 6;
static mut FSHOOKID: i32 = -1;
static mut FSHOOK: i32 = -1;
static mut FS64: i32 = 0;
static mut FS_NEL: DWORD = 0;
static mut FS_N2S: DWORD = 0;
static mut FS_LOD: DWORD = 0;
static mut FS_COL: DWORD = 0;
static mut FS_NCOL: DWORD = 0;
static mut FS_FUNC: DWORD = 0;
static mut FS_OVL: DWORD = 0;
static mut FS_CAP: i32 = 0;
static mut FS_FLAGS: i32 = 0;
static mut FS_ALLOCA: i32 = 0;
static mut FS_NOHOME: i32 = 0;
static mut FS_COOKIE: i32 = 0;
static mut FS_GSCOPY: i32 = 0;
unsafe fn fsbit(sbv: DWORD, n: i32) -> i32 {      /* bit n of an SBV (14.00/15.00 64-bit nodes, 13.10 32-bit) */
    let mut x = if sbv != 0 { rd(sbv) } else { 0 };
    let mut k = 0;
    while x != 0 && pinc!(k, 100000) {
        let base = rd(x);
        if GSBV32 != 0 {
            if base == (n & !31) as DWORD { return (rd(x + 8) >> (n & 31) & 1) as i32; }
            x = rd(x + 4);
        } else {
            if base == (n & !63) as DWORD { return ((if (n & 63) < 32 { rd(x + 4) } else { rd(x + 8) }) >> (n & 31) & 1) as i32; }
            x = rd(x + 0xc);
        }
    }
    0
}
unsafe fn fsname(sym: DWORD, nm: *mut u8, max: i32) {   /* the listing's name of a frame element */
    let k = rb(sym + FS_KIND as u32);
    let rec = rd(sym + FS_SSR as u32);
    let mut s = [0u8; VNMAX];
    if k == 3 { snp!(nm, max, "tv%lu", rd(sym + FS_TNUM as u32)); *nm.add(max as usize - 1) = 0; return; }
    let sp = if rec != 0 { rd(rec + 4) } else { 0 };
    let scope = if rec != 0 { rd(rec + 0x28) } else { 0 };
    if sp != 0 { rstr(sp, s.as_mut_ptr(), VNMAX as i32); }
    if s[0] == 0 { snp!(nm, max, "$T%lu", scope); }
    else if scope != 0 && k != 5 && FS64 == 0 { snp!(nm, max, "%s$%lu", s.as_ptr(), scope); }   /* a parameter: name$ */
    else { snp!(nm, max, "%s$", s.as_ptr()); }   /* x64: the stem `ch$` */
    *nm.add(max as usize - 1) = 0;
}
unsafe fn fsmatch(want: *const u8, nm: *const u8) -> bool {   /* exact listing name, or (no '$' in want) its stem */
    let (mut a, mut b) = (want, nm);
    if eq(want, nm) { return true; }
    let n = strlen(want);
    let dl = strchr(want, b'$' as i32);
    if !dl.is_null() && !(*want.add(n - 1) == b'$' && dl as *const u8 == want.add(n - 1) && *want != b'$') { return false; }
    if *a == b'_' { a = a.add(1); }
    if *b == b'_' { b = b.add(1); }
    let n = strcspn(a, z!("$"));
    n == strcspn(b, z!("$")) && strncmp(a, b, n) == 0 && *b.add(n) == b'$'
}
unsafe fn fsrenum(var: *mut u8, nel: i32, n2s: DWORD, n: i32, fn_: *const u8) {   /* `x$N` renumbered: see the C */
    let mut hits = 0;
    let mut nm = [0u8; VNMAX];
    let mut stem = [0u8; VNMAX];
    let mut got = [0u8; VNMAX];
    let dl = strrchr(var, b'$' as i32);
    if *var == b'@' || *var == b'$' || dl.is_null() || *dl.add(1) == 0 || strspn(dl.add(1), z!("0123456789")) != strlen(dl.add(1)) { return; }
    for j in 0..nel { fsname(rd(n2s + 4 * j as u32), nm.as_mut_ptr(), VNMAX as i32); if eq(var, nm.as_ptr()) { return; } }
    snp!(stem.as_mut_ptr(), VNMAX, "%.*s", (dl as usize - var as usize + 1) as i32, var); stem[VNMAX - 1] = 0;
    got[0] = 0;
    for j in 0..nel {
        fsname(rd(n2s + 4 * j as u32), nm.as_mut_ptr(), VNMAX as i32);
        if fsmatch(stem.as_ptr(), nm.as_ptr()) { hits += 1; strcpy(got.as_mut_ptr(), nm.as_ptr()); }
    }
    if hits != 1 { return; }
    out!("# c2force %d renumbered %s %s -> %s (no element has the old scope number; one has its stem %s)\n", n, fn_,
         var, got.as_ptr(), stem.as_ptr());
    strcpy(var, got.as_ptr());
}
unsafe fn fsoff(sym: DWORD) -> i32 {
    (if rb(sym + FS_KIND as u32) == 3 { rd(sym + FS_TOFF as u32) } else { rd(rd(sym + FS_SSR as u32) + 0x18) }) as i32
}
unsafe fn fsload(line: *mut u8, n: i32) {           /* slot FUNC VAR OFF */
    let mut fn_ = [0u8; FNMAX];
    let mut var = [0u8; VNMAX];
    let mut o = [0u8; 32];
    let mut e: *mut u8 = null_mut();
    cstrip(line);
    if nfsdir as usize >= MAXFS || sscanf(line, z!("slot %1023s %255s %31s"), fn_.as_mut_ptr(), var.as_mut_ptr(), o.as_mut_ptr()) != 3 {
        out!("# c2force %d bad\n", n); return;
    }
    let d = &mut fsdir[nfsdir as usize];
    nfsdir += 1;
    *d = core::mem::zeroed();
    d.n = n; strcpy(d.func.as_mut_ptr(), fn_.as_ptr()); strcpy(d.var.as_mut_ptr(), var.as_ptr());
    d.idx = if var[0] == b'@' { atoi(var.as_ptr().add(1)) } else { -1 };   /* @IDX: the element number */
    d.home = -1;
    if o[0] == b'p' && o[1].is_ascii_digit() {    /* x64: pI, parameter home slot I (packer offset 8 + 8I) */
        d.home = strtol(o.as_ptr().add(1), &mut e, 10);
        d.off = 8 + 8 * d.home;
    } else { d.off = strtol(o.as_ptr(), &mut e, 0); }
    if *e != 0 || (d.home >= 0 && FS64 == 0) { out!("# c2force %d bad\n", n); nfsdir -= 1; return; }
    if d.home >= 0 { out!("# c2force %d directive slot %s %s p%d\n", n, d.func.as_ptr(), d.var.as_ptr(), d.home); }
    else { out!("# c2force %d directive slot %s %s %ld\n", n, d.func.as_ptr(), d.var.as_ptr(), d.off); }
}
unsafe fn fsovl(off: i32, sz: i32) -> DWORD {   /* the overlay whose range holds [off, off+sz) */
    let mut o = rd(FS_OVL + delta);
    let mut k = 0;
    while o != 0 && pinc!(k, 100000) {
        let b = rd(o) as i32;
        let s = rd(o + 4) as i32;
        if b <= off && off + sz <= b + s { return o; }
        o = rd(o + 0x10);
    }
    0
}
unsafe fn fsinlist(o: DWORD, sym: DWORD) -> bool {
    let mut n = rd(o + 8);
    let mut k = 0;
    while n != 0 && pinc!(k, 100000) { if rd(n + 4) == sym { return true; } n = rd(n); }
    false
}
unsafe fn fsunlink(sym: DWORD) -> bool {           /* take sym out of every overlay list; 1 if it was in one */
    let mut o = rd(FS_OVL + delta);
    let mut was = false;
    let mut k = 0;
    while o != 0 && pinc!(k, 100000) {
        if fsinlist(o, sym) {
            was = true;
            if rd(rd(o + 8)) != 0 {             /* its only member stays listed: fsempty drops the range */
                let mut pp = (o + 8) as *mut u32;
                loop {
                    let n = ld(pp);
                    if n == 0 { break; }
                    if rd(n + 4) == sym { st(pp, rd(n)); break; }
                    pp = n as *mut u32;
                }
            }
        }
        o = rd(o + 0x10);
    }
    was
}
unsafe fn fsappend(o: DWORD, sym: DWORD) {         /* at the tail: StkUpdateOverlayOffsets reads the head's offset */
    let mut pp = (o + 8) as *mut u32;
    let node = HeapAlloc(GetProcessHeap(), 8, 8) as *mut u32;   /* HEAP_ZERO_MEMORY */
    if node.is_null() { return; }
    while ld(pp) != 0 { pp = ld(pp) as *mut u32; }
    *node.add(1) = sym;
    st(pp, node as DWORD);
}
unsafe fn fsempty() {    /* an overlay none of whose listed members sits in it any more keeps no range */
    let mut o = rd(FS_OVL + delta);
    let mut k = 0;
    while o != 0 && pinc!(k, 100000) {
        let b = rd(o) as i32;
        let sz = rd(o + 4) as i32;
        if rd(o + 8) != 0 && sz != 0 {
            let mut any = false;
            let mut q = 0;
            let mut n = rd(o + 8);
            while n != 0 && pinc!(q, 100000) {
                let x = fsoff(rd(n + 4));
                let xz = rd(rd(n + 4) + 0x20) as i32;
                if x < b + sz && b < x + xz { any = true; }
                n = rd(n);
            }
            if !any { wr(o + 4, 0); }
        }
        o = rd(o + 0x10);
    }
}
const MAXFE: usize = 2048;
static mut fs_why: [[u8; 300]; MAXFE] = [[0; 300]; MAXFE];
static mut fs_ce: [i32; MAXFE] = [0; MAXFE];
static mut fs_cd: [i32; MAXFE] = [0; MAXFE];
static mut fs_cok: [i32; MAXFE] = [0; MAXFE];
static mut fs_ccol: [i32; MAXFE] = [0; MAXFE];
static mut fs_coff: [i32; MAXFE] = [0; MAXFE];
static mut fs_cov: [DWORD; MAXFE] = [0; MAXFE];
unsafe fn force_slot(_r: *mut Regs, _stk: *mut u32) {
    let mut fn_ = [0u8; 1024];
    let mut nm = [0u8; VNMAX];
    let mut xn = [0u8; VNMAX];
    let (why, ce, cd, cok, coff, cov) = (&mut fs_why, &mut fs_ce, &mut fs_cd, &mut fs_cok, &mut fs_coff, &mut fs_cov);
    let mut gs = false;
    let mut nc = 0usize;
    if nfsdir == 0 || fcurname(fn_.as_mut_ptr(), 1024) == 0 { return; }
    let fnp = fn_.as_ptr();
    let nel = rd(FS_NEL + delta) as i32;
    let n2s = rd(FS_N2S + delta);
    let lod = rd(FS_LOD + delta);
    let col = rd(FS_COL + delta);
    let ncol = rd(FS_NCOL + delta) as i32;
    let func = rd(FS_FUNC + delta);
    if nel <= 0 || nel > 100000 || n2s == 0 || lod == 0 { return; }
    let mut j = 0;
    while j < ncol && j < 100000 { if rb(col + 0x1c * j as u32 + 0x18) != 0 { gs = true; } j += 1; }
    for i in 0..nfsdir as usize {                  /* 1: each directive on its own */
        let d = &mut fsdir[i];
        let mut w: *const u8 = null();
        let mut wb = [0u8; 300];
        if !fmine(d.func.as_ptr(), fnp) { continue; }
        d.seen += 1;
        if d.idx < 0 { fsrenum(d.var.as_mut_ptr(), nel, n2s, d.n, fnp); }
        let mut e = -1i32;
        let mut hits = 0;
        for j in 0..nel {
            fsname(rd(n2s + 4 * j as u32), nm.as_mut_ptr(), VNMAX as i32);
            if if d.idx >= 0 { j == d.idx } else { fsmatch(d.var.as_ptr(), nm.as_ptr()) } { if e < 0 { e = j; } hits += 1; }
        }
        if e < 0 {
            let mut ls = [0u8; 400];
            let mut m = 0i32;
            let mut j = 0;
            while j < nel && m < 400 - 100 {
                let xs = rd(n2s + 4 * j as u32);
                fsname(xs, xn.as_mut_ptr(), VNMAX as i32);
                m += snpp!(ls.as_mut_ptr().add(m as usize), 400 - m, if m != 0 { z!(" %s@%ld") } else { z!("%s@%ld") }, xn.as_ptr(), fsoff(xs));
                j += 1;
            }
            out!("# c2force %d refused %s %s elem -1: missing (no frame element of that name; the %d elements: %s)\n",
                 d.n, fnp, d.var.as_ptr(), nel, ls.as_ptr());
            continue;
        }
        let sym = rd(n2s + 4 * e as u32);
        fsname(sym, nm.as_mut_ptr(), VNMAX as i32);
        let eoff = fsoff(sym);
        let esz = rd(sym + 0x20) as i32;
        let ek = rb(sym + 4);
        let mut c = 0;
        while c < nc { if ce[c] == e { break; } c += 1; }
        if hits > 1 { w = z!("ambiguous (several elements have that name: give @IDX)"); }
        else if c < nc { w = z!("duplicate (an earlier directive moves this element)"); }
        else if d.off == eoff {
            out!("# c2force %d same %s %s elem %d size %ld %ld\n", d.n, fnp, nm.as_ptr(), e, esz, eoff);
            continue;
        }
        else if ek == 5 { w = z!("param (a parameter's home is fixed by the calling convention)"); }
        else if gs { w = z!("gs (the function has /GS buffers: their order against the cookie is not checked)"); }
        else if fsovl(eoff, esz) == 0 { w = z!("layout (the element's own slot is in no overlay as read: wrong build offsets?)"); }
        else if nc >= MAXFE { w = z!("too many (more than 2048 slot moves in one function)"); }
        if w.is_null() {
            let code = rb(sym + 0x2c);
            let mut a: i32 = if code != 0 { 1i32.wrapping_shl(code as u32 - 1) } else { 1 };
            let mut cap = if func != 0 { rd(func + FS_CAP as u32) as i32 } else { 0 };
            if cap == 0 { cap = 4; }
            if a > cap { a = cap; }
            if d.off % a != 0 {
                snp!(wb.as_mut_ptr(), 300, "align (offset %ld is not a multiple of %ld, the packer's alignment for it)", d.off, a);
                wb[299] = 0; w = wb.as_ptr();
            } else if fsovl(d.off, esz) == 0 {
                w = z!("noslot (no colour slot holds the whole range: the frame would grow, or it straddles two slots)");
            }
        }
        if !w.is_null() {
            out!("# c2force %d refused %s %s elem %d size %ld %ld want %ld: %s\n", d.n, fnp, nm.as_ptr(), e, esz, eoff, d.off, w);
            continue;
        }
        ce[nc] = e; cd[nc] = i as i32; coff[nc] = d.off; cov[nc] = fsovl(d.off, esz); cok[nc] = 1; nc += 1;
    }
    loop {                                         /* 2: the layout as a whole */
        let mut drop = false;
        for c in 0..nc {
            if cok[c] == 0 { continue; }
            let sym = rd(n2s + 4 * ce[c] as u32);
            let eo = coff[c];
            let ez = rd(sym + 0x20) as i32;
            why[c][0] = 0;
            let mut nov = 0;
            for j in 0..nel {
                let wl = strlen(why[c].as_ptr()) as i32;
                if j == ce[c] { continue; }
                if why[c][0] != 0 && strncmp(why[c].as_ptr(), z!("overlap"), 7) != 0 { break; }   /* one param-home / shared reason is enough */
                let xs = rd(n2s + 4 * j as u32);
                let mut xm = false;
                let mut q = 0;
                while q < nc { if cok[q] != 0 && ce[q] == j { xm = true; break; } q += 1; }
                let xo = if xm { coff[q] } else { fsoff(xs) };
                let xz = rd(xs + 0x20) as i32;
                if xo >= eo + ez || eo >= xo + xz { continue; }
                fsname(xs, xn.as_mut_ptr(), VNMAX as i32);
                let conflict = fsbit(rd(lod + 4 * ce[c] as u32), j) != 0 || fsbit(rd(lod + 4 * j as u32), ce[c]) != 0
                    || (rb(sym + 6) & 4) != 0 || (rb(xs + 6) & 4) != 0;
                let wp = why[c].as_mut_ptr();
                if why[c][0] != 0 {                  /* every other element it overlaps, named */
                    if conflict {
                        if wl < 240 {
                            snp!(wp.add(wl as usize - 1), 300 - wl, "; %s%s at %ld size %ld)", xn.as_ptr(),
                                 if xm { z!(" (moved)") } else { z!("") }, xo, xz);
                        } else if pp!(nov) == 0 { snp!(wp.add(wl as usize - 1), 300 - wl, "; ..)"); }
                    }
                }
                else if rb(xs + 4) == 5 && func != 0 && (rd(func + FS_COOKIE as u32) != 0 || (rd(func + FS_FLAGS as u32) & FS_GSCOPY as DWORD) != 0
                    || (rd(func + FS_FLAGS as u32) & FS_ALLOCA as DWORD) != 0 || (rb(func + FS_NOHOME as u32) & 1) != 0) {
                    snp!(wp, 300, "param-home (%s's home: c2 offers no parameter homes in this function: a /GS cookie or GS copies, alloca, or FUNC's no-home bit)", xn.as_ptr());
                }
                else if rb(sym + 4) == 4 && rb(xs + 4) == 4 && rd(xs) == rd(sym) {
                    snp!(wp, 300, "shared (%s has the same storage record)", xn.as_ptr());
                }
                else if conflict {
                    snp!(wp, 300, "overlap (%s%s at %ld size %ld is live at the same time%s)", xn.as_ptr(),
                         if xm { z!(" (moved)") } else { z!("") }, xo, xz,
                         if (rb(sym + 6) & 4) != 0 || (rb(xs + 6) & 4) != 0 { z!(": one of the two never shares (fl6 & 4)") } else { z!("") });
                }
                why[c][299] = 0;
            }
            if why[c][0] != 0 { cok[c] = 0; drop = true; }
        }
        if !drop { break; }
    }
    for c in 0..nc {
        let d = &fsdir[cd[c] as usize];
        let sym = rd(n2s + 4 * ce[c] as u32);
        fsname(sym, nm.as_mut_ptr(), VNMAX as i32);
        if cok[c] == 0 {
            out!("# c2force %d refused %s %s elem %d size %ld %ld want %ld: %s\n", d.n, fnp, nm.as_ptr(), ce[c], rd(sym + 0x20) as i32,
                 fsoff(sym), coff[c], why[c].as_ptr());
        }
    }
    for c in 0..nc {                               /* 3: apply */
        let d = &fsdir[cd[c] as usize];
        if cok[c] == 0 { continue; }
        let sym = rd(n2s + 4 * ce[c] as u32);
        fsname(sym, nm.as_mut_ptr(), VNMAX as i32);
        let was = fsoff(sym);
        if !fsinlist(cov[c], sym) && fsunlink(sym) { fsappend(cov[c], sym); }   /* (13.10 lists address-taken ones only) */
        if rb(sym + 4) == 3 { wr(sym + 0x28, coff[c] as DWORD); }
        else { wr(rd(sym) + 0x18, coff[c] as DWORD); }
        out!("# c2force %d applied %s %s elem %d size %ld %ld -> %ld slot %ld %ld\n", d.n, fnp, nm.as_ptr(), ce[c],
             rd(sym + 0x20) as i32, was, coff[c], rd(cov[c]) as i32, rd(cov[c] + 4) as i32);
    }
    fsempty();
}

/* c2force colour order and width (`corder`, `cwidth`, `pad`): see the C's comment. */
const MAXFK: usize = 32;
const MAXFKV: usize = 256;
#[repr(C)]
struct FKDir { n: i32, kind: i32, nv: i32, seen: i32, func: [u8; FNMAX], var: [[u8; VNMAX]; MAXFKV], w: i32 }   /* kind 0 corder, 1 cwidth, 2 pad */
static mut fkdir: [FKDir; MAXFK] = unsafe { core::mem::zeroed() };
static mut nfkdir: i32 = 0;
static mut FKHOOKID: i32 = -1;
static mut FKHOOK: i32 = -1;
static mut FK_NPAR: DWORD = 0;
static mut fkstep: FLoc = FLOC0;      /* the offset loop's step */
static mut FK64: i32 = 0;
static mut fk64this: FLoc = FLOC0;
static mut FS_TFUNC: DWORD = 0;
static mut FS_TOVL: DWORD = 0;
static mut FS_TNOHOME: DWORD = 0;
static mut FS_TMOD: DWORD = 0;        /* fslot64's: TLS offsets, MOD / FUNC / StackPack fields */
static mut FS_MODGS: i32 = 0;
static mut FS_SHADOW: i32 = 0;
static mut FS_ONEL: i32 = 0;
static mut FS_OLOD: i32 = 0;
static mut FS_OCOL: i32 = 0;
static mut FS_ONCOL: i32 = 0;
static mut FS_ONPAR: i32 = 0;
static mut FS_ON2S: i32 = 0;
static mut FS_NNEXT: i32 = 0;
static mut fk_rest: [u8; 32768] = [0; 32768];
unsafe fn fkload(line: *mut u8, n: i32) {
    let mut kw = [0u8; 16];
    let mut fn_ = [0u8; FNMAX];
    let rest = fk_rest.as_mut_ptr();
    cstrip(line);
    strtok(line, z!("\r\n"));
    if nfkdir as usize >= MAXFK || sscanf(line, z!("%15s %1023s %32767[^\n]"), kw.as_mut_ptr(), fn_.as_mut_ptr(), rest) != 3 { out!("# c2force %d bad\n", n); return; }
    let d = &mut fkdir[nfkdir as usize];
    *d = core::mem::zeroed();
    d.n = n; strcpy(d.func.as_mut_ptr(), fn_.as_ptr());
    d.kind = if eq(kw.as_ptr(), z!("cwidth")) { 1 } else if eq(kw.as_ptr(), z!("pad")) { 2 } else { 0 };
    let mut p = strtok(rest, z!(" \t<"));
    while !p.is_null() {
        if d.nv as usize >= MAXFKV { out!("# c2force %d bad (a corder chain of more than %d elements)\n", n, MAXFKV as i32); return; }
        if d.kind != 0 && d.nv == 1 {
            let mut e: *mut u8 = null_mut();
            d.w = strtol(p, &mut e, 0);
            if *e != 0 { out!("# c2force %d bad\n", n); return; }
            d.nv += 1;
            p = strtok(null_mut(), z!(" \t<"));
            continue;
        }
        strncpy(d.var[d.nv as usize].as_mut_ptr(), p, VNMAX - 1);
        d.nv += 1;
        p = strtok(null_mut(), z!(" \t<"));
    }
    if if d.kind != 0 { d.nv != 2 } else { d.nv < 2 } { out!("# c2force %d bad\n", n); return; }
    nfkdir += 1;
    if d.kind != 0 { out!("# c2force %d directive %s %s %s %ld\n", n, if d.kind == 2 { z!("pad") } else { z!("cwidth") }, d.func.as_ptr(), d.var[0].as_ptr(), d.w); }
    else { out!("# c2force %d directive corder %s %s ..%s\n", n, d.func.as_ptr(), d.var[0].as_ptr(), d.var[d.nv as usize - 1].as_ptr()); }
}
unsafe fn fkcolour(var: *const u8, nel: i32, n2s: DWORD, col: DWORD, ncol: i32, why: *mut u8, max: i32) -> i32 {
    let mut e = -1;
    let mut hits = 0;
    let mut nm = [0u8; VNMAX];
    for j in 0..nel {
        fsname(rd(n2s + 4 * j as u32), nm.as_mut_ptr(), VNMAX as i32);
        if if *var == b'@' { j == atoi(var.add(1)) } else { fsmatch(var, nm.as_ptr()) } { if e < 0 { e = j; } hits += 1; }
    }
    if e < 0 { snp!(why, max, "missing (no frame element %s)", var); return -1; }
    if hits > 1 { snp!(why, max, "ambiguous (%d elements are %s: give @IDX)", hits, var); return -1; }
    for c in 0..ncol { if fsbit(rd(col + 0x1c * c as u32), e) != 0 { return c; } }
    snp!(why, max, "nocolour (no colour lists %s, element %d)", var, e);
    -1
}
static mut fk_buf: [u8; 32768] = [0; 32768];
static mut fk_cs: [i32; MAXFKV] = [0; MAXFKV];
static mut fk_ps: [i32; MAXFKV] = [0; MAXFKV];
static mut fk_tmp: [[u8; 0x1c]; MAXFKV] = [[0; 0x1c]; MAXFKV];
unsafe fn force_colours(r: *mut Regs, stk: *mut u32) {
    let (buf, cs, ps, tmp) = (&mut fk_buf, &mut fk_cs, &mut fk_ps, &mut fk_tmp);
    let mut fn_ = [0u8; 1024];
    let mut why = [0u8; 300];
    let mut gs = false;
    let (nel, n2s, col, ncol, npar, func, ebpf);
    let mut defcap: i32 = 4;
    if nfkdir == 0 || fcurname(fn_.as_mut_ptr(), 1024) == 0 { return; }
    let fnp = fn_.as_ptr();
    if FK64 != 0 {                                /* x64: StackPack's own fields, FUNC from the TLS block; rsp-upward */
        let th = ld(flocp(&fk64this, r, stk));
        let tls = tlsblock();
        if th == 0 || tls == 0 { return; }
        nel = rd(th + FS_ONEL as u32) as i32; n2s = rd(th + FS_ON2S as u32); col = rd(th + FS_OCOL as u32); ncol = rd(th + FS_ONCOL as u32) as i32;
        npar = rd(th + FS_ONPAR as u32) as i32; func = rd(tls + FS_TFUNC);
        ebpf = false; defcap = 16;                   /* colour nparams lowest; the cap FUNC+0x4c, else 16 */
    } else {
        nel = rd(FS_NEL + delta) as i32; n2s = rd(FS_N2S + delta); col = rd(FS_COL + delta); ncol = rd(FS_NCOL + delta) as i32;
        npar = rd(FK_NPAR + delta) as i32; func = rd(FS_FUNC + delta);
        ebpf = ld(flocp(&fkstep, r, stk)) as i32 == 1;   /* the offset loop's step: +1 EBP frame, -1 ESP */
    }
    if nel <= 0 || nel > 100000 || n2s == 0 || col == 0 || ncol <= 0 || ncol > 100000 || npar < 0 || npar > ncol { return; }
    for j in 0..ncol { if rb(col + 0x1c * j as u32 + 0x18) != 0 { gs = true; } }
    let frame = if FK64 != 0 { z!("rsp") } else if ebpf { z!("ebp") } else { z!("esp") };
    for i in 0..nfkdir as usize {
        let d = &mut fkdir[i];
        if !fmine(d.func.as_ptr(), fnp) { continue; }
        d.seen += 1;
        why[0] = 0;
        let wp = why.as_mut_ptr();
        for k in 0..(if d.kind != 0 { 1 } else { d.nv }) as usize { fsrenum(d.var[k].as_mut_ptr(), nel, n2s, d.n, fnp); }
        if d.kind == 2 {                           /* pad VAR N (test only) */
            let c = fkcolour(d.var[0].as_ptr(), nel, n2s, col, ncol, wp, 300);
            if c < 0 { out!("# c2force %d refused %s pad %s: %s\n", d.n, fnp, d.var[0].as_ptr(), wp); continue; }
            let sz = rd(col + 0x1c * c as u32 + 8) as i32;
            if FK64 != 0 { snp!(wp, 300, "x64 (pad is built for the x86 packer only)"); }
            else if c < npar { snp!(wp, 300, "param (colour %d is a parameter's home)", c); }
            else if gs { snp!(wp, 300, "gs (the function has /GS buffers)"); }
            else if d.w <= 0 || d.w > 256 { snp!(wp, 300, "bad (%ld bytes: want 1..256)", d.w); }
            if why[0] != 0 { out!("# c2force %d refused %s pad %s colour %d size %ld: %s\n", d.n, fnp, d.var[0].as_ptr(), c, sz, wp); continue; }
            wr(col + 0x1c * c as u32 + 8, (sz + d.w) as DWORD);
            out!("# c2force %d applied %s pad %s colour %d size %ld -> %ld (%s frame; test only)\n", d.n, fnp, d.var[0].as_ptr(), c,
                 sz, sz + d.w, if ebpf { z!("ebp") } else { z!("esp") });
            continue;
        }
        if d.kind == 1 {                           /* cwidth VAR N */
            let c = fkcolour(d.var[0].as_ptr(), nel, n2s, col, ncol, wp, 300);
            if c < 0 { out!("# c2force %d refused %s cwidth %s: %s\n", d.n, fnp, d.var[0].as_ptr(), wp); continue; }
            let a = rd(col + 0x1c * c as u32 + 0x14) as i32;
            let sz = rd(col + 0x1c * c as u32 + 8) as i32;
            let mut cap = if func != 0 { rd(func + FS_CAP as u32) as i32 } else { 0 };
            if cap == 0 { cap = defcap; }
            if c < npar && FK64 != 0 { snp!(wp, 300, "param (colour %d is parameter home p%d: homes are never reordered or widened)", c, c); }
            else if c < npar { snp!(wp, 300, "param (colour %d is a parameter's home)", c); }
            else if gs { snp!(wp, 300, "gs (the function has /GS buffers)"); }
            else if d.w <= 0 || (d.w & (d.w - 1)) != 0 { snp!(wp, 300, "bad (%ld is not a power of two)", d.w); }
            else if d.w < a { snp!(wp, 300, "narrower (%ld is below the colour's own alignment %ld)", d.w, a); }
            else if d.w > cap { snp!(wp, 300, "align (%ld is above the function's alignment cap %ld)", d.w, cap); }
            if why[0] != 0 { out!("# c2force %d refused %s cwidth %s colour %d size %ld align %ld: %s\n", d.n, fnp, d.var[0].as_ptr(), c, sz, a, wp); continue; }
            if d.w == a { out!("# c2force %d same %s cwidth %s colour %d size %ld align %ld\n", d.n, fnp, d.var[0].as_ptr(), c, sz, a); continue; }
            wr(col + 0x1c * c as u32 + 0x14, d.w as DWORD);
            out!("# c2force %d applied %s cwidth %s colour %d size %ld align %ld -> %ld\n", d.n, fnp, d.var[0].as_ptr(), c, sz, a, d.w);
            continue;
        }
        let nv = d.nv as usize;
        let mut k = 0usize;
        while k < nv && why[0] == 0 {              /* corder A < B < .. */
            cs[k] = fkcolour(d.var[k].as_ptr(), nel, n2s, col, ncol, wp, 300);
            if cs[k] < 0 { break; }
            if cs[k] < npar && FK64 != 0 {
                snp!(wp, 300, "param (%s is in colour %d, parameter home p%d: homes are a space of their own, never reordered)", d.var[k].as_ptr(), cs[k], cs[k]);
            } else if cs[k] < npar { snp!(wp, 300, "param (%s is in colour %d, a parameter's home)", d.var[k].as_ptr(), cs[k]); }
            let mut j = 0;
            while j < k && why[0] == 0 {
                if cs[j] == cs[k] { snp!(wp, 300, "same (%s and %s are one colour, %d)", d.var[j].as_ptr(), d.var[k].as_ptr(), cs[k]); }
                j += 1;
            }
            k += 1;
        }
        if why[0] == 0 && gs { snp!(wp, 300, "gs (the function has /GS buffers: their order against the cookie is not checked)"); }
        if why[0] != 0 { out!("# c2force %d refused %s corder: %s\n", d.n, fnp, wp); continue; }
        for k in 0..nv { ps[k] = cs[k]; }          /* the positions, ascending */
        for k in 1..nv { let mut j = k; while j > 0 && ps[j - 1] > ps[j] { ps.swap(j, j - 1); j -= 1; } }
        /* address order: an ESP frame puts colour 0 lowest, an EBP frame highest */
        let pos = |k: usize| if ebpf { ps[nv - 1 - k] } else { ps[k] };
        let mut moved = false;
        for k in 0..nv { if cs[k] != pos(k) { moved = true; } }
        let mut m = 0i32;
        buf[0] = 0;
        for k in 0..nv {
            m += snp!(buf.as_mut_ptr().add(m as usize), 32768 - m, " %s c%d->c%d", d.var[k].as_ptr(), cs[k], pos(k));
        }
        if !moved { out!("# c2force %d same %s corder%s (%s frame)\n", d.n, fnp, buf.as_ptr(), frame); continue; }
        for k in 0..nv { core::ptr::copy_nonoverlapping((col + 0x1c * cs[k] as u32) as *const u8, tmp[k].as_mut_ptr(), 0x1c); }
        for k in 0..nv { core::ptr::copy_nonoverlapping(tmp[k].as_ptr(), (col + 0x1c * pos(k) as u32) as *mut u8, 0x1c); }
        out!("# c2force %d applied %s corder%s (%s frame)\n", d.n, fnp, buf.as_ptr(), frame);
    }
}

/* c2force colour membership (csplit, cjoin): see the C's comment. */
const MAXFEL: usize = 512;          /* csplit / cjoin lines (MAXFE is the slot moves of one function) */
#[repr(C)]
struct FEDir { n: i32, kind: i32, func: [u8; FNMAX], a: [u8; VNMAX], b: [u8; VNMAX], seen: i32 }   /* kind 0 csplit, 1 cjoin */
static mut fedir: [FEDir; MAXFEL] = unsafe { core::mem::zeroed() };
static mut nfedir: i32 = 0;
static mut FEHOOKID: i32 = -1;
static mut FEHOOK: i32 = -1;
static mut fesym: FLoc = FLOC0;
static mut feret: FLoc = FLOC0;
static mut fenpar: FLoc = FLOC0;
static mut fenparg: DWORD = 0;
static mut fepend: i32 = -1;
static mut fe_e: i32 = 0;
static mut fe_c: i32 = 0;
static mut fe_c0: i32 = 0;
static mut fe_ncol: i32 = 0;
static mut fe_npar: i32 = 0;
static mut fe_col: DWORD = 0;
static mut fe_sz: [DWORD; 512] = [0; 512];
unsafe fn feload(line: *mut u8, n: i32) {           /* csplit FUNC VAR / cjoin FUNC A B */
    let mut kw = [0u8; 16];
    let mut fn_ = [0u8; FNMAX];
    let mut a = [0u8; VNMAX];
    let mut b = [0u8; VNMAX];
    cstrip(line);
    b[0] = 0;
    let k = sscanf(line, z!("%15s %1023s %255s %255s"), kw.as_mut_ptr(), fn_.as_mut_ptr(), a.as_mut_ptr(), b.as_mut_ptr());
    if nfedir as usize >= MAXFEL || k < 3 || k != (if !eq(kw.as_ptr(), z!("cjoin")) { 3 } else { 4 }) { out!("# c2force %d bad\n", n); return; }
    let d = &mut fedir[nfedir as usize];
    nfedir += 1;
    *d = core::mem::zeroed();
    d.n = n; d.kind = eq(kw.as_ptr(), z!("cjoin")) as i32;
    strcpy(d.func.as_mut_ptr(), fn_.as_ptr()); strcpy(d.a.as_mut_ptr(), a.as_ptr()); strcpy(d.b.as_mut_ptr(), b.as_ptr());
    out!("# c2force %d directive %s %s %s%s%s\n", n, kw.as_ptr(), fn_.as_ptr(), a.as_ptr(), if d.kind != 0 { z!(" ") } else { z!("") }, b.as_ptr());
}
unsafe fn feelem(var: *const u8, nel: i32, n2s: DWORD) -> i32 {   /* the element of that name; -1 missing, -2 ambiguous */
    let mut e = -1;
    let mut hits = 0;
    let mut nm = [0u8; VNMAX];
    for j in 0..nel {
        fsname(rd(n2s + 4 * j as u32), nm.as_mut_ptr(), VNMAX as i32);
        if if *var == b'@' { j == atoi(var.add(1)) } else { fsmatch(var, nm.as_ptr()) } { if e < 0 { e = j; } hits += 1; }
    }
    if hits > 1 { -2 } else { e }
}
unsafe fn fejoins(e: i32, sym: DWORD, c: i32, nel: i32) -> i32 {     /* colorElemental's own test of colour c: 0 ok, 1 size, 2 conflict */
    let lod = rd(FS_LOD + delta);
    let le = rd(lod + 4 * e as u32);
    let mem = rd(fe_col + 0x1c * c as u32);
    if rd(sym + FS_SIZE as u32) as i32 > 2 * rd(fe_col + 0x1c * c as u32 + 8) as i32 { return 1; }
    if fsbit(rd(fe_col + 0x1c * c as u32 + 4), e) != 0 { return 2; }
    for j in 0..nel { if fsbit(mem, j) != 0 && fsbit(le, j) != 0 { return 2; } }
    0
}
unsafe fn force_elem(r: *mut Regs, stk: *mut u32) -> bool {      /* 1: a forced call (the exit must put the sizes back) */
    let mut fn_ = [0u8; 1024];
    let mut nm = [0u8; VNMAX];
    let mut pn = [0u8; VNMAX];
    let mut why = [0u8; 200];
    fepend = -1;
    if nfedir == 0 || fcurname(fn_.as_mut_ptr(), 1024) == 0 { return false; }
    let fnp = fn_.as_ptr();
    let sym = ld(flocp(&fesym, r, stk));
    let nel = rd(FS_NEL + delta) as i32;
    let n2s = rd(FS_N2S + delta);
    fe_col = rd(FS_COL + delta);
    let ncol = rd(FS_NCOL + delta) as i32;
    let npar = if fenparg != 0 { rd(fenparg + delta) as i32 } else { ld(flocp(&fenpar, r, stk)) as i32 };
    let func = rd(FS_FUNC + delta);
    if sym == 0 || nel <= 0 || nel > 100000 || n2s == 0 || fe_col == 0 || ncol < 0 || ncol > 500 || npar < 0 || npar > ncol { return false; }
    let e = rd(sym + 0x3c) as i32;
    if e < 0 || e >= nel { return false; }
    fsname(sym, nm.as_mut_ptr(), VNMAX as i32);
    let mut cpick = -1;
    let mut c = ncol - 1;
    while c >= npar { if fejoins(e, sym, c, nel) == 0 { cpick = c; break; } c -= 1; }   /* c2's pick */
    let wp = why.as_mut_ptr();
    for i in 0..nfedir as usize {
        let d = &mut fedir[i];
        if fmine(d.func.as_ptr(), fnp) {
            fsrenum(d.a.as_mut_ptr(), nel, n2s, d.n, fnp);
            if d.kind != 0 { fsrenum(d.b.as_mut_ptr(), nel, n2s, d.n, fnp); }
        }
        let ia = if d.a[0] == b'@' { atoi(d.a.as_ptr().add(1)) == e } else { fsmatch(d.a.as_ptr(), nm.as_ptr()) };
        let ib = d.kind != 0 && (if d.b[0] == b'@' { atoi(d.b.as_ptr().add(1)) == e } else { fsmatch(d.b.as_ptr(), nm.as_ptr()) });
        if !ia && !ib { continue; }
        if !fmine(d.func.as_ptr(), fnp) { continue; }
        let kindn = if d.kind != 0 { z!("cjoin") } else { z!("csplit") };
        let x = feelem(if ia { d.a.as_ptr() } else { d.b.as_ptr() }, nel, n2s);
        if x == -2 {
            out!("# c2force %d refused %s %s %s: ambiguous (several elements are %s: give @IDX)\n", d.n, fnp, kindn, nm.as_ptr(),
                 if ia { d.a.as_ptr() } else { d.b.as_ptr() });
            continue;
        }
        if x != e { continue; }                     /* the name is another element's */
        d.seen += 1;
        why[0] = 0;
        if func != 0 && FS_COOKIE != 0 && rd(func + FS_COOKIE as u32) != 0 { snp!(wp, 200, "gs (the function has a /GS cookie)"); }
        if d.kind == 0 {                           /* csplit */
            if why[0] != 0 { out!("# c2force %d refused %s csplit %s elem %d: %s\n", d.n, fnp, nm.as_ptr(), e, wp); continue; }
            if cpick < 0 { out!("# c2force %d same %s csplit %s elem %d: a colour of its own (no colour takes it)\n", d.n, fnp, nm.as_ptr(), e); continue; }
            fe_c = -1;
        } else {                                   /* cjoin: the partner must be coloured already */
            let other = if ia { d.b.as_ptr() } else { d.a.as_ptr() };
            let p = feelem(other, nel, n2s);
            if p == -1 { out!("# c2force %d refused %s cjoin %s: missing (no frame element %s)\n", d.n, fnp, nm.as_ptr(), other); continue; }
            if p == -2 { out!("# c2force %d refused %s cjoin %s: ambiguous (several elements are %s: give @IDX)\n", d.n, fnp, nm.as_ptr(), other); continue; }
            let mut xc = -1;
            for k in 0..ncol { if fsbit(rd(fe_col + 0x1c * k as u32), p) != 0 { xc = k; break; } }
            if xc < 0 { continue; }                 /* not coloured yet: it is the later one and joins this element's colour */
            fsname(rd(n2s + 4 * p as u32), pn.as_mut_ptr(), VNMAX as i32);
            if why[0] == 0 && xc < npar { snp!(wp, 200, "param (%s is in colour %d, a parameter's home: homes are offered before colorElemental)", pn.as_ptr(), xc); }
            let mut k = 0;
            if why[0] == 0 && { k = fejoins(e, sym, xc, nel); k == 1 } {
                snp!(wp, 200, "size (%s is %ld bytes, more than twice colour %d's %ld: c2's size test)", nm.as_ptr(),
                     rd(sym + FS_SIZE as u32) as i32, xc, rd(fe_col + 0x1c * xc as u32 + 8) as i32);
            }
            else if why[0] == 0 && k == 2 {
                snp!(wp, 200, "conflict (%s is live where a member of colour %d is defined, or the other way round: LiveOnDef)", nm.as_ptr(), xc);
            }
            if why[0] != 0 { out!("# c2force %d refused %s cjoin %s elem %d colour %d (%s): %s\n", d.n, fnp, nm.as_ptr(), e, xc, pn.as_ptr(), wp); continue; }
            if cpick == xc { out!("# c2force %d same %s cjoin %s elem %d colour %d (%s)\n", d.n, fnp, nm.as_ptr(), e, xc, pn.as_ptr()); continue; }
            fe_c = xc;
        }
        if ncol - npar > 512 { return false; }
        for c in npar..ncol {                      /* every local colour but the target refuses by c2's size test */
            fe_sz[(c - npar) as usize] = rd(fe_col + 0x1c * c as u32 + 8);
            if c != fe_c { wr(fe_col + 0x1c * c as u32 + 8, 0); }
        }
        fepend = i as i32; fe_e = e; fe_c0 = cpick; fe_ncol = ncol; fe_npar = npar;
        return true;
    }
    false
}
unsafe fn force_elem_exit() {               /* colorElemental returned: the sizes back, and what it did */
    let mut fn_ = [0u8; 1024];
    let mut nm = [0u8; VNMAX];
    let mut now = -1;
    let col = rd(FS_COL + delta);
    if fepend < 0 { return; }
    let d = &fedir[fepend as usize];
    fepend = -1;
    if col != fe_col { out!("# c2force %d refused ? %s: layout (the colour table moved)\n", d.n, d.a.as_ptr()); return; }
    for c in fe_npar..fe_ncol {
        let szp = col + 0x1c * c as u32 + 8;
        if c != fe_c || rd(szp) == 0 { wr(szp, fe_sz[(c - fe_npar) as usize]); }
        else if (rd(szp) as i32) < fe_sz[(c - fe_npar) as usize] as i32 { wr(szp, fe_sz[(c - fe_npar) as usize]); }
    }
    let ncol = rd(FS_NCOL + delta) as i32;
    for c in 0..ncol { if fsbit(rd(col + 0x1c * c as u32), fe_e) != 0 { now = c; break; } }
    fcurname(fn_.as_mut_ptr(), 1024);
    fsname(rd(rd(FS_N2S + delta) + 4 * fe_e as u32), nm.as_mut_ptr(), VNMAX as i32);
    let kindn = if d.kind != 0 { z!("cjoin") } else { z!("csplit") };
    if if d.kind != 0 { now == fe_c } else { now >= fe_ncol } {
        out!("# c2force %d applied %s %s %s elem %d colour %d -> %d%s\n", d.n, fn_.as_ptr(), kindn, nm.as_ptr(), fe_e,
             fe_c0, now, if d.kind != 0 { z!("") } else { z!(" (new)") });
    } else {
        out!("# c2force %d refused %s %s %s elem %d: layout (colorElemental put it in colour %d)\n", d.n, fn_.as_ptr(),
             kindn, nm.as_ptr(), fe_e, now);
    }
}

/* c2force slots on x64 (cl 17.00 StackPack; docs/c2/c2force.md "x64 slots"): see the C's comment. */
static mut fs64this: FLoc = FLOC0;
const MAXFC64: usize = 512;
unsafe fn fs64pos(t: *mut u8, max: i32, home: bool, off: i32) {
    if home { snp!(t, max, "p%ld", (off - 8) / 8); } else { snp!(t, max, "%ld", off); }
    *t.add(max as usize - 1) = 0;
}
static mut fs64node: [DWORD; MAXFC64] = [0; MAXFC64];
unsafe fn force_slot64(r: *mut Regs, stk: *mut u32) {
    let mut fn_ = [0u8; 1024];
    let mut nm = [0u8; VNMAX];
    let mut xn = [0u8; VNMAX];
    let mut ob = [0u8; 24];
    let mut nb = [0u8; 24];
    let mut bb = [0u8; 24];
    let (why, ce, cd, cok, ccol, coff, node) = (&mut fs_why, &mut fs_ce, &mut fs_cd, &mut fs_cok, &mut fs_ccol, &mut fs_coff, &mut fs64node);
    let mut gs = false;
    let mut nc = 0usize;
    if nfsdir == 0 || fcurname(fn_.as_mut_ptr(), 1024) == 0 { return; }
    let fnp = fn_.as_ptr();
    let th = ld(flocp(&fs64this, r, stk));
    let tls = tlsblock();
    if th == 0 || tls == 0 { return; }
    let nel = rd(th + FS_ONEL as u32) as i32;
    let n2s = rd(th + FS_ON2S as u32);
    let lod = rd(th + FS_OLOD as u32);
    let col = rd(th + FS_OCOL as u32);
    let ncol = rd(th + FS_ONCOL as u32) as i32;
    let npar = rd(th + FS_ONPAR as u32) as i32;
    let func = rd(tls + FS_TFUNC);
    let mod_ = rd(tls + FS_TMOD);
    if nel <= 0 || nel > 100000 || n2s == 0 || lod == 0 || col == 0 || ncol <= 0 || ncol > MAXFC64 as i32 { return; }
    /* the overlay list: one node per colour, newest first (ColorStackElements' offset loop pushes colour c's node) */
    let mut nn = 0i32;
    let mut o = rd(tls + FS_TOVL);
    while o != 0 && nn <= MAXFC64 as i32 {
        if (nn as usize) < MAXFC64 { node[nn as usize] = o; }
        nn += 1;
        o = rd(o + FS_NNEXT as u32);
    }
    if nn == ncol { for c in 0..(ncol / 2) as usize { node.swap(c, ncol as usize - 1 - c); } }
    let mut cap = if func != 0 { rd(func + FS_CAP as u32) as i32 } else { 0 };
    if cap == 0 { cap = 16; }
    let nP = func != 0 && rb(func + FS_SHADOW as u32) != 0 && rd(tls + FS_TNOHOME) == 0;
    for j in 0..ncol { if rb(col + 0x1c * j as u32 + 0x18) != 0 { gs = true; } }
    let colof = |e: i32| -> i32 { let mut ec = 0; while ec < ncol && fsbit(rd(col + 0x1c * ec as u32), e) == 0 { ec += 1; } ec };
    for i in 0..nfsdir as usize {                  /* 1: each directive on its own */
        let d = &mut fsdir[i];
        let mut w: *const u8 = null();
        let mut wb = [0u8; 300];
        if !fmine(d.func.as_ptr(), fnp) { continue; }
        d.seen += 1;
        if d.idx < 0 { fsrenum(d.var.as_mut_ptr(), nel, n2s, d.n, fnp); }
        let mut e = -1i32;
        let mut hits = 0;
        for j in 0..nel {
            fsname(rd(n2s + 4 * j as u32), nm.as_mut_ptr(), VNMAX as i32);
            if if d.idx >= 0 { j == d.idx } else { fsmatch(d.var.as_ptr(), nm.as_ptr()) } { if e < 0 { e = j; } hits += 1; }
        }
        fs64pos(nb.as_mut_ptr(), 24, d.home >= 0, d.off);
        if e < 0 {
            let mut ls = [0u8; 400];
            let mut m = 0i32;
            let mut j = 0;
            while j < nel && m < 400 - 100 {
                let xs = rd(n2s + 4 * j as u32);
                fsname(xs, xn.as_mut_ptr(), VNMAX as i32);
                let ec = colof(j);
                fs64pos(ob.as_mut_ptr(), 24, ec < npar, fsoff(xs));
                m += snpp!(ls.as_mut_ptr().add(m as usize), 400 - m, if m != 0 { z!(" %s@%s") } else { z!("%s@%s") }, xn.as_ptr(), ob.as_ptr());
                j += 1;
            }
            out!("# c2force %d refused %s %s elem -1: missing (no frame element of that name; the %d elements: %s)\n",
                 d.n, fnp, d.var.as_ptr(), nel, ls.as_ptr());
            continue;
        }
        let sym = rd(n2s + 4 * e as u32);
        fsname(sym, nm.as_mut_ptr(), VNMAX as i32);
        let eoff = fsoff(sym);
        let esz = rd(sym + FS_SIZE as u32) as i32;
        let ek = rb(sym + FS_KIND as u32);
        let ec = colof(e);
        fs64pos(ob.as_mut_ptr(), 24, ec < npar, eoff);
        let mut tc = -1i32;                          /* the target colour: a home by its offset, a local by range */
        if d.home >= 0 { for k in 0..npar { if rd(col + 0x1c * k as u32 + 0x10) as i32 == d.off { tc = k; break; } } }
        else if nn == ncol {
            for k in npar..ncol {
                let b = rd(node[k as usize]) as i32;
                let z_ = rd(node[k as usize] + 4) as i32;
                if b <= d.off && d.off + esz <= b + z_ { tc = k; break; }
            }
        }
        let mut c = 0;
        while c < nc { if ce[c] == e { break; } c += 1; }
        if hits > 1 { w = z!("ambiguous (several elements have that name: give @IDX)"); }
        else if c < nc { w = z!("duplicate (an earlier directive moves this element)"); }
        else if ec < ncol && tc == ec && d.off == eoff {
            out!("# c2force %d same %s %s elem %d size %ld %s\n", d.n, fnp, nm.as_ptr(), e, esz, ob.as_ptr());
            continue;
        }
        else if ek == 5 { w = z!("param (a parameter's home is fixed by the calling convention)"); }
        else if gs { w = z!("gs (the function has /GS buffers: their order against the cookie is not checked)"); }
        else if nn != ncol || ec >= ncol || !fsinlist(node[ec as usize], sym) || eoff < rd(node[ec as usize]) as i32
            || eoff + esz > rd(node[ec as usize]) as i32 + rd(node[ec as usize] + 4) as i32 {
            w = z!("layout (the element's own colour, overlay node or offset does not read as such: wrong build offsets?)");
        }
        else if nc >= MAXFE { w = z!("too many (more than 2048 slot moves in one function)"); }
        if w.is_null() {
            let code = rb(sym + FS_ACODE as u32);
            let mut a: i32 = if code != 0 { 1i32.wrapping_shl(code as u32 - 1) } else { 1 };
            if d.home >= 0 {
                if !nP || (mod_ != 0 && (rb(mod_ + FS_MODGS as u32) & 1) != 0 && rd(func + FS_COOKIE as u32) != 0) || (rd(func + FS_FLAGS as u32) & FS_GSCOPY as DWORD) != 0 {
                    w = z!("param-home (c2 offers no parameter homes to locals in this function: FUNC+0x9c clear (dynamic alignment, ...), a /GS cookie or GS parameter copies)");
                } else if tc < 0 {
                    snp!(wb.as_mut_ptr(), 300, "noslot (no parameter home p%d: the function has %d parameter colours)", d.home, npar);
                    wb[299] = 0; w = wb.as_ptr();
                } else if (d.off - 8) % a != 0 {
                    snp!(wb.as_mut_ptr(), 300, "align (home p%d: (%ld - 8) is not a multiple of %ld, the packer's home test)", d.home, d.off, a);
                    wb[299] = 0; w = wb.as_ptr();
                } else if esz > rd(col + 0x1c * tc as u32 + 8) as i32 {
                    snp!(wb.as_mut_ptr(), 300, "noslot (%ld bytes do not fit home p%d's %ld)", esz, d.home, rd(col + 0x1c * tc as u32 + 8) as i32);
                    wb[299] = 0; w = wb.as_ptr();
                }
            } else {
                if a > cap { a = cap; }
                if d.off % a != 0 {
                    snp!(wb.as_mut_ptr(), 300, "align (offset %ld is not a multiple of %ld, the packer's alignment for it)", d.off, a);
                    wb[299] = 0; w = wb.as_ptr();
                } else if tc < 0 {
                    w = z!("noslot (no local colour holds the whole range: the frame would grow, or it straddles two slots)");
                }
            }
        }
        if !w.is_null() {
            out!("# c2force %d refused %s %s elem %d size %ld %s want %s: %s\n", d.n, fnp, nm.as_ptr(), e, esz, ob.as_ptr(), nb.as_ptr(), w);
            continue;
        }
        ce[nc] = e; cd[nc] = i as i32; coff[nc] = d.off; ccol[nc] = tc; cok[nc] = 1; nc += 1;
    }
    loop {                                         /* 2: the layout as a whole */
        let mut drop = false;
        for c in 0..nc {
            if cok[c] == 0 { continue; }
            let sym = rd(n2s + 4 * ce[c] as u32);
            let eo = coff[c];
            let ez = rd(sym + FS_SIZE as u32) as i32;
            let ehome = ccol[c] < npar;
            why[c][0] = 0;
            let mut j = 0;
            while j < nel && why[c][0] == 0 {
                if j == ce[c] { j += 1; continue; }
                let xs = rd(n2s + 4 * j as u32);
                let mut xm = false;
                let mut q = 0;
                while q < nc { if cok[q] != 0 && ce[q] == j { xm = true; break; } q += 1; }
                let (xo, xc) = if xm { (coff[q], ccol[q]) } else { (fsoff(xs), colof(j)) };
                if xc >= ncol || (xc < npar) != ehome { j += 1; continue; }          /* another space: never the same bytes */
                let xz = rd(xs + FS_SIZE as u32) as i32;
                if xo >= eo + ez || eo >= xo + xz { j += 1; continue; }
                fsname(xs, xn.as_mut_ptr(), VNMAX as i32);
                fs64pos(ob.as_mut_ptr(), 24, ehome, xo);
                let wp = why[c].as_mut_ptr();
                if rb(sym + FS_KIND as u32) == 4 && rb(xs + FS_KIND as u32) == 4 && rd(xs + FS_SSR as u32) == rd(sym + FS_SSR as u32) {
                    snp!(wp, 300, "shared (%s has the same storage record)", xn.as_ptr());
                }
                else if fsbit(rd(lod + 4 * ce[c] as u32), j) != 0 || fsbit(rd(lod + 4 * j as u32), ce[c]) != 0 || (rb(sym + FS_FL6 as u32) & 4) != 0
                    || (rb(xs + FS_FL6 as u32) & 4) != 0 {
                    snp!(wp, 300, "overlap (%s%s at %s size %ld is live at the same time%s)", xn.as_ptr(),
                         if xm { z!(" (moved)") } else { z!("") }, ob.as_ptr(), xz,
                         if (rb(sym + FS_FL6 as u32) & 4) != 0 || (rb(xs + FS_FL6 as u32) & 4) != 0 { z!(": one of the two never shares (fl6 & 4)") } else { z!("") });
                }
                why[c][299] = 0;
                j += 1;
            }
            if why[c][0] != 0 { cok[c] = 0; drop = true; }
        }
        if !drop { break; }
    }
    for c in 0..nc {
        let d = &fsdir[cd[c] as usize];
        if cok[c] != 0 { continue; }
        let sym = rd(n2s + 4 * ce[c] as u32);
        fsname(sym, nm.as_mut_ptr(), VNMAX as i32);
        let ec = colof(ce[c]);
        fs64pos(ob.as_mut_ptr(), 24, ec < npar, fsoff(sym));
        fs64pos(nb.as_mut_ptr(), 24, ccol[c] < npar, coff[c]);
        out!("# c2force %d refused %s %s elem %d size %ld %s want %s: %s\n", d.n, fnp, nm.as_ptr(), ce[c], rd(sym + FS_SIZE as u32) as i32,
             ob.as_ptr(), nb.as_ptr(), why[c].as_ptr());
    }
    for c in 0..nc {                               /* 3: apply */
        let d = &fsdir[cd[c] as usize];
        if cok[c] == 0 { continue; }
        let sym = rd(n2s + 4 * ce[c] as u32);
        fsname(sym, nm.as_mut_ptr(), VNMAX as i32);
        let ec = colof(ce[c]);
        fs64pos(ob.as_mut_ptr(), 24, ec < npar, fsoff(sym));
        fs64pos(nb.as_mut_ptr(), 24, ccol[c] < npar, coff[c]);
        fs64pos(bb.as_mut_ptr(), 24, ccol[c] < npar, rd(node[ccol[c] as usize]) as i32);
        if ccol[c] != ec {                     /* out of its node's list (its only member stays: the size goes) */
            if rd(rd(node[ec as usize] + 8)) != 0 {
                let mut pp = (node[ec as usize] + 8) as *mut u32;
                loop {
                    let x = ld(pp);
                    if x == 0 { break; }
                    if rd(x + 4) == sym { st(pp, rd(x)); break; }
                    pp = x as *mut u32;
                }
            }
            if !fsinlist(node[ccol[c] as usize], sym) { fsappend(node[ccol[c] as usize], sym); }
        }
        if rb(sym + FS_KIND as u32) == 3 { wr(sym + FS_TOFF as u32, coff[c] as DWORD); }
        else { wr(rd(sym + FS_SSR as u32) + 0x18, coff[c] as DWORD); }
        out!("# c2force %d applied %s %s elem %d size %ld %s -> %s slot %s %ld\n", d.n, fnp, nm.as_ptr(), ce[c],
             rd(sym + FS_SIZE as u32) as i32, ob.as_ptr(), nb.as_ptr(), bb.as_ptr(), rd(node[ccol[c] as usize] + 4) as i32);
    }
    let mut k = npar;
    while nc != 0 && k < ncol {   /* a local colour none of whose listed members stays in it keeps no range */
        let nk = node[k as usize];
        if rd(nk + 4) != 0 {
            let mut stays = false;
            let mut qq = 0;
            let mut x = rd(nk + 8);
            while x != 0 && pinc!(qq, 100000) && !stays {
                stays = true;
                for q in 0..nc { if cok[q] != 0 && rd(n2s + 4 * ce[q] as u32) == rd(x + 4) && ccol[q] != k { stays = false; } }
                x = rd(x);
            }
            if !stays { wr(nk + 4, 0); }
        }
        k += 1;
    }
}

/* c2force schedule (ticket T32 M4, docs/c2/c2force.md "Schedule"): see the C's comment. */
const MAXFO: usize = 512;
#[repr(C)]
struct FODir { n: i32, func: [u8; FNMAX], region: i32, nlex: i32, lex: [i32; 96], hold: i32 }
static mut fodir: [FODir; MAXFO] = unsafe { core::mem::zeroed() };
static mut nfodir: i32 = 0;
static mut FQPICKID: i32 = -1;
static mut FQREGID: i32 = -1;
static mut FQPICK: i32 = -1;
static mut FQREG: i32 = -1;
static mut FQREGION: i32 = -1;
static mut FQ_READY: DWORD = 0;
static mut FQ_ENTRY: DWORD = 0;
static mut FQ_EXIT: DWORD = 0;
static mut FQ_LEX: i32 = 0;
static mut FQ_UNIT: i32 = 0;
static mut FQ_FL: i32 = 0;
static mut FQ_BAD: DWORD = 0;
static mut FQ_SPEED: DWORD = 0;
static mut FQ_LAST: DWORD = 0;
static mut FQ_BUSY: DWORD = 0;
static mut FQ_BADKIND: i32 = -1;
static mut fqnbusy: i32 = 0;
static mut fqhasunit: i32 = 0;
static mut fqunit: FLoc = FLOC0;
static mut fqbusy: [FLoc; 2] = [FLOC0; 2];
static mut fqfunc: [u8; 1024] = [0; 1024];
unsafe fn foload(line: *mut u8, n: i32) {           /* order|hold FUNC R L1 < L2 [< ..] */
    let mut fn_ = [0u8; FNMAX];
    let mut kw = [0u8; 16];
    let mut r: i32 = 0;
    let mut e: *mut u8 = null_mut();
    cstrip(line);
    let mut p = line;
    while *p != 0 { if *p == b'<' { *p = b' '; } p = p.add(1); }
    if nfodir as usize >= MAXFO { out!("# c2force %d bad (too many order / hold lines: at most %d)\n", n, MAXFO as i32); return; }
    if sscanf(line, z!("%15s %1023s %d"), kw.as_mut_ptr(), fn_.as_mut_ptr(), &mut r) != 3 { out!("# c2force %d bad\n", n); return; }
    let d = &mut fodir[nfodir as usize];
    *d = core::mem::zeroed();
    d.n = n; strcpy(d.func.as_mut_ptr(), fn_.as_ptr()); d.region = r; d.hold = eq(kw.as_ptr(), z!("hold")) as i32;
    p = strstr(line, fn_.as_ptr()).add(strlen(fn_.as_ptr()));   /* C: the first occurrence (FUNC inside the keyword: bad) */
    strtol(p, &mut p, 10);                        /* R */
    while d.nlex < 96 {
        let v = strtol(p, &mut e, 10);
        if e == p { break; }
        d.lex[d.nlex as usize] = v; d.nlex += 1; p = e;
    }
    while *p == b' ' || *p == b'\t' || *p == b'\r' || *p == b'\n' { p = p.add(1); }
    if d.nlex == 96 && (*p).is_ascii_digit() { out!("# c2force %d bad (a chain of more than 96 nodes)\n", n); return; }
    if d.nlex < 2 || *p != 0 { out!("# c2force %d bad\n", n); return; }
    nfodir += 1;
    let mut ch = [0u8; 600];
    let mut m = 0i32;
    let mut q = 0;
    while q < d.nlex && m < 600 - 16 {
        m += snpp!(ch.as_mut_ptr().add(m as usize), 600 - m, if q != 0 { z!("<%d") } else { z!("%d") }, d.lex[q as usize]);
        q += 1;
    }
    ch[599] = 0;
    out!("# c2force %d directive %s %s %d %s\n", n, if d.hold != 0 { z!("hold") } else { z!("order") }, d.func.as_ptr(), d.region, ch.as_ptr());
}
unsafe fn force_region() {                  /* SchSchedGraph: a new region of the function being compiled */
    let mut fn_ = [0u8; 1024];
    if nfodir == 0 || fcurname(fn_.as_mut_ptr(), 1024) == 0 { return; }
    if !eq(fn_.as_ptr(), fqfunc.as_ptr()) { strcpy(fqfunc.as_mut_ptr(), fn_.as_ptr()); FQREGION = -1; }
    FQREGION += 1;
}
unsafe fn fqlex(x: DWORD) -> i32 { (rd(x + FQ_LEX as u32) & 0xffff) as i32 }
unsafe fn fqnode(lex: i32) -> DWORD {                    /* the region's node of that lexical index, or 0 */
    let mut x = rd(FQ_ENTRY + delta);
    let ex = rd(FQ_EXIT + delta);
    let mut k = 0;
    while x != 0 && pinc!(k, 100000) {
        if fqlex(x) == lex { return x; }
        if x == ex { break; }
        x = rd(x);
    }
    0
}
unsafe fn fqready(node: DWORD) -> bool {
    let mut x = rd(FQ_READY + delta);
    let mut k = 0;
    while x != 0 && pinc!(k, 100000) { if x == node { return true; } x = rd(x + 0x10); }
    false
}
/* fqbad's calls: kind 1 (13.10) ecx esi, edx [last], eax ready head, push node; kind 0 edi = node. esp is restored
 * from ebp afterwards, as the C's frame did (whether or not the callee pops the pushed node). */
global_asm!(
    ".globl _c2t_callbad1",
    "_c2t_callbad1:",
    "push ebp", "mov ebp, esp", "push ebx", "push esi", "push edi",
    "push dword ptr [ebp+12]",
    "mov ecx, dword ptr [ebp+16]", "mov edx, dword ptr [ebp+20]", "mov eax, dword ptr [ebp+24]",
    "call dword ptr [ebp+8]",
    "lea esp, [ebp-12]", "pop edi", "pop esi", "pop ebx", "pop ebp", "ret",
    ".globl _c2t_callbad0",
    "_c2t_callbad0:",
    "push ebp", "mov ebp, esp", "push ebx", "push esi", "push edi",
    "mov edi, dword ptr [ebp+12]",
    "call dword ptr [ebp+8]",
    "lea esp, [ebp-12]", "pop edi", "pop esi", "pop ebx", "pop ebp", "ret",
);
extern "C" {
    fn c2t_callbad1(f: DWORD, node: DWORD, a1: DWORD, a2: DWORD, a3: DWORD) -> DWORD;
    fn c2t_callbad0(f: DWORD, node: DWORD) -> DWORD;
}
unsafe fn fqbad(node: DWORD, r: *mut Regs) -> bool {   /* c2's SchmdBadForFPSch for node, called as SchSelectInstrs calls it */
    let f = FQ_BAD + delta;
    if FQ_BADKIND < 0 || FQ_BAD == 0 { return false; }
    if FQ_SPEED != 0 && rd(FQ_SPEED + delta) == 0 { return false; }   /* SchSelectInstrs calls it only under _Speed */
    let res = if FQ_BADKIND == 1 { c2t_callbad1(f, node, (*r).esi, rd(FQ_LAST + delta), rd(FQ_READY + delta)) }
              else { c2t_callbad0(f, node) };
    res != 0
}
unsafe fn fqx87before(node: DWORD) -> i32 {              /* lex of an unissued x87 node of lower lex in the region, or -1 */
    let mut x = rd(FQ_ENTRY + delta);
    let ex = rd(FQ_EXIT + delta);
    let mut k = 0;
    let l = fqlex(node);
    let mut best = -1;
    while x != 0 && pinc!(k, 100000) {
        if x == ex { break; }
        if !(x == node || (rb(x + FQ_FL as u32) & 0x10) != 0 || (rd(x + FQ_UNIT as u32) & 0xff) != 2) {
            let lx = fqlex(x);
            if lx < l && (best < 0 || lx < best) { best = lx; }
        }
        x = rd(x);
    }
    best
}
unsafe fn fqmatch(d: &FODir) -> bool { d.region == FQREGION && fmine(d.func.as_ptr(), fqfunc.as_ptr()) }
unsafe fn fqheld(node: DWORD, by: *mut DWORD) -> i32 {      /* 1 + the hold directive that holds node: an earlier node unissued */
    let l = fqlex(node);
    for i in 0..nfodir as usize {
        let d = &fodir[i];
        if d.hold == 0 || !fqmatch(d) { continue; }
        let mut pb = 0;
        while pb < d.nlex && d.lex[pb as usize] != l { pb += 1; }
        let mut q = 0;
        while q < pb && pb < d.nlex {
            let x = fqnode(d.lex[q as usize]);
            if x != 0 && (rb(x + FQ_FL as u32) & 0x10) == 0 { if !by.is_null() { *by = x; } return i as i32 + 1; }
            q += 1;
        }
    }
    0
}
unsafe fn fqsetunit(a: DWORD, r: *mut Regs, stk: *mut u32) {   /* the issued node's unit (and busy figure) where B's are */
    let ua = (rd(a + FQ_UNIT as u32) & 0xffff) as i32;
    if fqhasunit == 0 { return; }
    let pu = flocp(&fqunit, r, stk);
    let nu = if (ua & 0xff) == 2 { 2 } else { 0 };
    let cu = ld(pu) as i16 as i32;
    if cu != nu && (nu == 2 || cu == 2) {
        st(pu, nu as DWORD);
        if FQ_BUSY != 0 {
            let mut bz = rd(FQ_BUSY + delta + 12 * nu as u32) as i32;
            if bz < 0 { bz = 0; }
            for j in 0..fqnbusy as usize { st(flocp(&fqbusy[j], r, stk), bz as DWORD); }
        }
    }
}
unsafe fn fqwaits(x: DWORD, b: DWORD, depth: i32) -> bool {  /* x waits on b through unissued DAG predecessors */
    let mut k = 0;
    if depth > 64 { return true; }                 /* (a guard: treated as waiting, so B is not held) */
    let mut e = rd(x + 8);
    while e != 0 && pinc!(k, 1000) {
        let f = rd(e + 8);
        if !(f == 0 || (rb(f + FQ_FL as u32) & 0x10) != 0) {
            if f == b || fqwaits(f, b, depth + 1) { return true; }
        }
        e = rd(e + 4);
    }
    false
}
unsafe fn fqhold(b: DWORD, ex: DWORD, r: *mut Regs) -> DWORD {   /* the node to issue instead of a held B, or 0 */
    for pass in 0..2 {                             /* after B in the ready list (c2's walk order), then from the head */
        let mut x = if pass != 0 { rd(FQ_READY + delta) } else { rd(b + 0x10) };
        let mut k = 0;
        while x != 0 && pinc!(k, 100000) {
            if pass != 0 && x == b { break; }
            let skip = x == b || x == ex || fqheld(x, null_mut()) != 0
                || (if (rd(x + FQ_UNIT as u32) & 0xff) == 2 { fqx87before(x) >= 0 } else { fqbad(x, r) });
            if !skip { return x; }
            x = rd(x + 0x10);
        }
    }
    0
}
unsafe fn force_pick(r: *mut Regs, stk: *mut u32) {
    let mut a: DWORD = 0;
    let mut da: i32 = -1;
    let mut any = false;
    if nfodir == 0 || FQREGION < 0 { return; }
    for i in 0..nfodir as usize { if fqmatch(&fodir[i]) { any = true; } }
    if !any { return; }
    let fq = fqfunc.as_ptr();
    let b = (*r).edi;
    let ex = rd(FQ_EXIT + delta);
    let mut lb = fqlex(b);
    let mut i = 0;
    while i < nfodir as usize && a == 0 {          /* the first chain through B with an earlier node ready */
        let d = &fodir[i];
        if fqmatch(d) {
            let mut pb = 0;
            while pb < d.nlex && d.lex[pb as usize] != lb { pb += 1; }
            let mut q = 0;
            while q < pb && pb < d.nlex {
                let x = fqnode(d.lex[q as usize]);
                if !(x == 0 || (rb(x + FQ_FL as u32) & 0x10) != 0) {
                    if x != ex && fqready(x) { a = x; da = i as i32; break; }
                }
                q += 1;
            }
        }
        i += 1;
    }
    if a != 0 {
        let ua = (rd(a + FQ_UNIT as u32) & 0xffff) as i32;
        let dn = fodir[da as usize].n;
        let xb = if (ua & 0xff) == 2 { fqx87before(a) } else { -1 };
        if (ua & 0xff) == 2 && xb >= 0 {
            out!("# c2force %d refused %s r %d lex %d < %d: x87-order (lex %d, an x87 instruction before it, is not issued: c2 issues x87 instructions in IL order, the FP stack order)\n",
                 dn, fq, FQREGION, fqlex(a), lb, xb);
            a = 0;
        } else if (ua & 0xff) != 2 && fqbad(a, r) {
            out!("# c2force %d refused %s r %d lex %d < %d: fpsch (SchmdBadForFPSch: right after an fxch an integer instruction waits while an x87 one is ready)\n",
                 dn, fq, FQREGION, fqlex(a), lb);
            a = 0;
        } else {
            out!("# c2force %d applied %s r %d lex %d < %d\n", dn, fq, FQREGION, fqlex(a), lb);
            (*r).edi = a;
            fqsetunit(a, r, stk);                  /* X's unit (and its busy figure) where B's are, when they differ */
        }
    }
    if a == 0 {                                    /* hold: B waits for an earlier chain node that is not ready */
        let mut w: DWORD = 0;
        let hd = fqheld(b, &mut w);
        if hd != 0 && w != ex && !fqready(w) {
            let wb = fqwaits(w, b, 0);
            let c = if wb { 0 } else { fqhold(b, ex, r) };
            if c != 0 {
                out!("# c2force %d held %s r %d lex %d for %d: issued lex %d\n", fodir[hd as usize - 1].n, fq, FQREGION, lb,
                     fqlex(w), fqlex(c));
                (*r).edi = c;
                fqsetunit(c, r, stk);
                a = c;
            } else {
                out!("# c2force %d hold %s r %d lex %d for %d: %s\n", fodir[hd as usize - 1].n, fq, FQREGION, lb,
                     fqlex(w), if wb { z!("it waits on this node through the DAG") } else { z!("no other ready node") });
            }
        }
    }
    if a != 0 { lb = fqlex(a); }
    for i in 0..nfodir as usize {                  /* the issued node: every earlier unissued node of its chains waits */
        let d = &fodir[i];
        if !fqmatch(d) { continue; }
        let mut pb = 0;
        while pb < d.nlex && d.lex[pb as usize] != lb { pb += 1; }
        let mut q = 0;
        while q < pb && pb < d.nlex {
            let lq = d.lex[q as usize];
            q += 1;
            let mut wt = [0u8; 200];
            let mut m = 0i32;
            let mut k = 0;
            let x = fqnode(lq);
            if x == 0 {
                out!("# c2force %d refused %s r %d lex %d < %d: missing (no node of lex %d in the region)\n", d.n, fq, FQREGION, lq, lb, lq);
                continue;
            }
            if (rb(x + FQ_FL as u32) & 0x10) != 0 { continue; }
            if x != ex && fqready(x) {
                out!("# c2force %d refused %s r %d lex %d < %d: passed (lex %d was ready: another chain's forced pick, or an x87 refusal, issued lex %d first)\n",
                     d.n, fq, FQREGION, lq, lb, lq, lb);
                continue;
            }
            wt[0] = 0;
            let mut e = rd(x + 8);
            while e != 0 && pinc!(k, 1000) && m < 200 - 12 {
                let f = rd(e + 8);
                if f != 0 && (rb(f + FQ_FL as u32) & 0x10) == 0 {
                    m += snpp!(wt.as_mut_ptr().add(m as usize), 200 - m, if m != 0 { z!(",%d") } else { z!("%d") }, fqlex(f));
                }
                e = rd(e + 4);
            }
            out!("# c2force %d refused %s r %d lex %d < %d: not-ready (lex %d waits on unissued lex %s)\n", d.n, fq,
                 FQREGION, lq, lb, lq, if m != 0 { wt.as_ptr() } else { z!("-") });
        }
    }
    out!("# c2force pick %s %d %d\n", fq, FQREGION, fqlex((*r).edi));
}

/* c2force operand swaps (ticket T35 M3a): see the C's comment. */
const MAXFW: usize = 512;
#[repr(C)]
struct FWDir { n: i32, func: [u8; FNMAX], k: i32, seen: i32 }
static mut fwdir: [FWDir; MAXFW] = unsafe { core::mem::zeroed() };
static mut nfwdir: i32 = 0;
static mut FWHOOKID: i32 = -1;
static mut FWHOOK: i32 = -1;
static mut fwcount: i32 = -1;
static mut FWPREID: i32 = -1;
static mut FWPRE: i32 = -1;
static mut fwmark: i32 = 0;
static mut FWFPCLS: DWORD = 0x4000;
static mut fwtup: FLoc = FLOC0;
static mut fwfunc: [u8; 1024] = [0; 1024];
unsafe fn fwload(line: *mut u8, n: i32) {           /* swap FUNC K */
    let mut fn_ = [0u8; FNMAX];
    let mut k: i32 = 0;
    cstrip(line);
    if nfwdir as usize >= MAXFW || sscanf(line, z!("swap %1023s %d"), fn_.as_mut_ptr(), &mut k) != 2 || k < 0 { out!("# c2force %d bad\n", n); return; }
    let d = &mut fwdir[nfwdir as usize];
    nfwdir += 1;
    *d = core::mem::zeroed();
    d.n = n; strcpy(d.func.as_mut_ptr(), fn_.as_ptr()); d.k = k;
    out!("# c2force %d directive swap %s %d\n", n, d.func.as_ptr(), d.k);
}
unsafe fn force_swap(r: *mut Regs, stk: *mut u32) {
    let mut fn_ = [0u8; 1024];
    if FWPRE >= 0 {                              /* the point is shared: only a node the sort path marked */
        if fwmark == 0 { return; }
        fwmark = 0;
    }
    if nfwdir == 0 || fcurname(fn_.as_mut_ptr(), 1024) == 0 { return; }
    let fnp = fn_.as_ptr();
    if !eq(fnp, fwfunc.as_ptr()) { strcpy(fwfunc.as_mut_ptr(), fnp); fwcount = -1; }
    fwcount += 1;
    out!("# c2force sort %s %d op %x\n", fnp, fwcount, rd(ld(flocp(&fwtup, r, stk)) + 4) & 0xffff);
    for i in 0..nfwdir as usize {
        let d = &fwdir[i];
        let mut nops = 0;
        if d.k != fwcount || !fmine(d.func.as_ptr(), fnp) { continue; }
        let tup = ld(flocp(&fwtup, r, stk));
        let op = rd(tup + 4) & 0xffff;
        (*r).eax = rd(tup + 0x28);                  /* the sorted list, as stored */
        let fp = (rd(tup + 8) >> 16 & 0xf000) == FWFPCLS;     /* the node's type (+0xa): x87 class */
        let mut x = (*r).eax;
        while x != 0 && nops < 1000 { nops += 1; x = rd(x); }
        let a = (*r).eax;
        let b = if a != 0 { rd(a) } else { 0 };
        let c = if b != 0 { rd(b) } else { 0 };
        if nops < 2 {
            out!("# c2force %d refused %s swap %d op %x n %d: single (one operand)\n", d.n, fnp, d.k, op, nops);
        } else if fp && nops > 2 {
            out!("# c2force %d refused %s swap %d op %x n %d: assoc (a floating-point chain of %d operands: another order is another rounding)\n",
                 d.n, fnp, d.k, op, nops, nops);
        } else {
            out!("# c2force %d applied %s swap %d op %x n %d w %x %x%s\n", d.n, fnp, d.k, op, nops, rd(a + 0x10),
                 rd(b + 0x10), if fp { z!(" x87") } else { z!("") });
            wr(b, a); wr(a, c); wr(tup + 0x28, b);   /* (a b c..) -> (b a c..) */
            if nops > 2 {   /* a chain: the list stays sorted by weight */
                let w = rd(a + 0x10); wr(a + 0x10, rd(b + 0x10)); wr(b + 0x10, w);
            }
        }
    }
}

/* c2force x87 stack or memory (T35 M3b): see the C's comment. */
const MAXFF2: usize = 512;
const FBBEN: i32 = -0x1000000;                /* spill's benefit: below any load cost (force_spill) */
#[repr(C)]
struct FFDir { n: i32, func: [u8; FNMAX], var: [u8; VNMAX], st: i32, nth: i32, seen: i32 }   /* nth: VAR#k (k-th insert) */
static mut ffdir: [FFDir; MAXFF2] = unsafe { core::mem::zeroed() };
static mut nffdir: i32 = 0;
static mut FFHOOKID: i32 = -1;
static mut FFHOOK: i32 = -1;
static mut FFCOLOR: i32 = 0;   /* FFCOLOR: 14.00 / 15.00, Color's class 1 at the spill point */
static mut ffweb: FLoc = FLOC0;
static mut ffcls: FLoc = FLOC0;
static mut FFCLSBASE: DWORD = 0;
unsafe fn ffload(line: *mut u8, n: i32) {           /* fpreg FUNC VAR st|mem */
    let mut fn_ = [0u8; FNMAX];
    let mut var = [0u8; VNMAX];
    let mut w = [0u8; 16];
    cstrip(line);
    if nffdir as usize >= MAXFF2 || sscanf(line, z!("fpreg %1023s %255s %15s"), fn_.as_mut_ptr(), var.as_mut_ptr(), w.as_mut_ptr()) != 3
        || (!eq(w.as_ptr(), z!("st")) && !eq(w.as_ptr(), z!("mem"))) {
        out!("# c2force %d bad\n", n); return;
    }
    let d = &mut ffdir[nffdir as usize];
    nffdir += 1;
    *d = core::mem::zeroed();
    d.n = n; strcpy(d.func.as_mut_ptr(), fn_.as_ptr()); d.st = eq(w.as_ptr(), z!("st")) as i32;
    let h = strchr(var.as_ptr(), b'#' as i32);    /* VAR#k: only the k-th web named VAR that FPColor's list inserts */
    if !h.is_null() { *h = 0; d.nth = atoi(h.add(1)); }
    strcpy(d.var.as_mut_ptr(), var.as_ptr());
    out!("# c2force %d directive fpreg %s %s %d %s\n", n, d.func.as_ptr(), d.var.as_ptr(), d.nth, w.as_ptr());
}
unsafe fn force_fpreg(r: *mut Regs, stk: *mut u32) {
    let mut fn_ = [0u8; 1024];
    let mut nm = [0u8; VNMAX];
    let mut fd = [0u8; VNMAX];
    let mut done = false;
    if nffdir == 0 || fcurname(fn_.as_mut_ptr(), 1024) == 0 { return; }
    let fnp = fn_.as_ptr();
    let gr = ld(flocp(&ffweb, r, stk));
    if gr == 0 { return; }
    if FFCOLOR != 0 {                              /* 14.00 / 15.00: only the x87 class (1) of Color's class loop */
        let mut c = ld(flocp(&ffcls, r, stk));
        if FFCLSBASE != 0 { c = (c - (FFCLSBASE + delta)) / 4; }   /* &_NewGlobregs[class] (c2 may be rebased) */
        if c != 1 { return; }
    }
    fgrname(gr, nm.as_mut_ptr(), VNMAX as i32);
    let hf = fgrfield(gr, fd.as_mut_ptr(), VNMAX as i32);   /* `fpreg FUNC t+4 st`: t's field at 4 */
    for pass in 0..2 {
        if done { break; }
        for i in 0..nffdir as usize {
            let d = &mut ffdir[i];
            if (!eq(d.var.as_ptr(), nm.as_ptr()) && !(hf && eq(d.var.as_ptr(), fd.as_ptr()))) || !fmine(d.func.as_ptr(), fnp) { continue; }
            if pass == 0 { d.seen += 1; }
            if done || !fpicks(d.nth, d.seen, pass) { continue; }
            done = true;
            let pr = rd(gr + 0xc) as i32;
            let be = rd(gr + 0x40) as i32;
            if d.st != 0 {
                wr(gr + 0xc, 0x7fffff00 - i as DWORD);   /* the st directives pop in file order */
                if be < 1 { wr(gr + 0x40, 1); }
            } else {
                wr(gr + 0x40, if FFCOLOR != 0 { FBBEN as DWORD } else { 0 });   /* Color: below any load cost, as `spill` */
            }
            out!("# c2force %d applied %s fpreg %s gr %x web %x prio %d benefit %d -> %s #%d%s\n", d.n, fnp, d.var.as_ptr(), gr,
                 rd(gr + 0x1c), pr, be, if d.st != 0 { z!("st") } else { z!("mem") }, d.seen, if FFCOLOR != 0 { z!(" color") } else { z!("") });
        }
    }
}

/* c2force spill / unspill: see the C's comment. */
const MAXFB: usize = 512;
const FBKEEP: i32 = 1;
#[repr(C)]
struct FBDir { n: i32, func: [u8; FNMAX], var: [u8; VNMAX], nth: i32, seen: i32, keep: i32 }
static mut fbdir: [FBDir; MAXFB] = unsafe { core::mem::zeroed() };
static mut nfbdir: i32 = 0;
static mut FBHOOKID: i32 = -1;
static mut FBHOOK: i32 = -1;
static mut fbweb: FLoc = FLOC0;
unsafe fn fbload(line: *mut u8, n: i32) {           /* spill FUNC VAR, unspill FUNC VAR */
    let mut kw = [0u8; 16];
    let mut fn_ = [0u8; FNMAX];
    let mut var = [0u8; VNMAX];
    cstrip(line);
    if nfbdir as usize >= MAXFB || sscanf(line, z!("%15s %1023s %255s"), kw.as_mut_ptr(), fn_.as_mut_ptr(), var.as_mut_ptr()) != 3 { out!("# c2force %d bad\n", n); return; }
    let d = &mut fbdir[nfbdir as usize];
    nfbdir += 1;
    *d = core::mem::zeroed();
    d.n = n; strcpy(d.func.as_mut_ptr(), fn_.as_ptr());
    d.keep = eq(kw.as_ptr(), z!("unspill")) as i32;
    let h = strchr(var.as_ptr(), b'#' as i32);
    if !h.is_null() { *h = 0; d.nth = atoi(h.add(1)); }
    strcpy(d.var.as_mut_ptr(), var.as_ptr());
    out!("# c2force %d directive %s %s %s %d\n", n, if d.keep != 0 { z!("unspill") } else { z!("spill") }, d.func.as_ptr(), d.var.as_ptr(), d.nth);
}
unsafe fn force_spill(r: *mut Regs, stk: *mut u32) {
    let mut fn_ = [0u8; 1024];
    let mut nm = [0u8; VNMAX];
    let mut knm = [0u8; 40];
    let mut done = false;
    if nfbdir == 0 || fcurname(fn_.as_mut_ptr(), 1024) == 0 { return; }
    let fnp = fn_.as_ptr();
    let gr = ld(flocp(&fbweb, r, stk));
    if gr == 0 { return; }
    fgrname(gr, nm.as_mut_ptr(), VNMAX as i32);
    let isk = fgrkname(gr, knm.as_mut_ptr(), 40);
    for pass in 0..2 {
        if done { break; }
        for i in 0..nfbdir as usize {
            let d = &mut fbdir[i];
            if (!eq(d.var.as_ptr(), nm.as_ptr()) && !(isk && eq(d.var.as_ptr(), knm.as_ptr()))) || !fmine(d.func.as_ptr(), fnp) { continue; }
            let lv = if isk && eq(d.var.as_ptr(), knm.as_ptr()) { knm.as_ptr() } else { nm.as_ptr() };
            if pass == 0 { d.seen += 1; }
            if done || !fpicks(d.nth, d.seen, pass) { continue; }
            done = true;
            let be = rd(gr + 0x40) as i32;
            if d.keep != 0 && be > 0 {
                out!("# c2force %d unspill %s %s gr %x web %x nrefs %d benefit %d kept\n", d.n, fnp, lv, gr,
                     rd(gr + 0x1c), rd(gr + 0x24) as i32, be);
                continue;
            }
            wr(gr + 0x40, (if d.keep != 0 { FBKEEP } else { FBBEN }) as DWORD);
            out!("# c2force %d %s %s %s gr %x web %x nrefs %d benefit %d -> %d\n", d.n, if d.keep != 0 { z!("unspill") } else { z!("spill") }, fnp,
                 lv, gr, rd(gr + 0x1c), rd(gr + 0x24) as i32, be, if d.keep != 0 { FBKEEP } else { FBBEN });
        }
    }
}

/* c2force prio (the order Color pops webs): see the C's comment. */
const MAXPR: usize = 512;
#[repr(C)]
struct PRDir { n: i32, func: [u8; FNMAX], var: [u8; VNMAX], nth: i32, seen: i32, mode: i32, val: i32 }   /* mode: 1 first, 2 last, 3 val, 4 same */
static mut prdir: [PRDir; MAXPR] = unsafe { core::mem::zeroed() };
static mut nprdir: i32 = 0;
unsafe fn prload(line: *mut u8, n: i32) {           /* prio FUNC VAR[#k] first|last|N */
    let mut fn_ = [0u8; FNMAX];
    let mut var = [0u8; VNMAX];
    let mut w = [0u8; 32];
    let mut e: *mut u8 = null_mut();
    let mut v: i32 = 0;
    cstrip(line);
    if nprdir as usize >= MAXPR || sscanf(line, z!("prio %1023s %255s %31s"), fn_.as_mut_ptr(), var.as_mut_ptr(), w.as_mut_ptr()) != 3 { out!("# c2force %d bad\n", n); return; }
    let wp = w.as_ptr();
    if !eq(wp, z!("first")) && !eq(wp, z!("last")) && !eq(wp, z!("same")) {
        v = strtol(wp, &mut e, 0);
        if *e != 0 || e as *const u8 == wp || v > 0x7ffffff0 || v < -0x7ffffff0 { out!("# c2force %d bad\n", n); return; }
    }
    let d = &mut prdir[nprdir as usize];
    nprdir += 1;
    *d = core::mem::zeroed();
    d.n = n; strcpy(d.func.as_mut_ptr(), fn_.as_ptr());
    d.mode = if eq(wp, z!("first")) { 1 } else if eq(wp, z!("last")) { 2 } else if eq(wp, z!("same")) { 4 } else { 3 };
    d.val = v;
    let h = strchr(var.as_ptr(), b'#' as i32);
    if !h.is_null() { *h = 0; d.nth = atoi(h.add(1)); }
    strcpy(d.var.as_mut_ptr(), var.as_ptr());
    out!("# c2force %d directive prio %s %s %d %s\n", n, d.func.as_ptr(), d.var.as_ptr(), d.nth, wp);
}
unsafe fn force_prio(r: *mut Regs, stk: *mut u32) {
    let mut fn_ = [0u8; 1024];
    let mut nm = [0u8; VNMAX];
    let mut knm = [0u8; 40];
    let mut done = false;
    if nprdir == 0 || fcurname(fn_.as_mut_ptr(), 1024) == 0 { return; }
    let fnp = fn_.as_ptr();
    let gr = ld(flocp(&fbweb, r, stk));
    if gr == 0 { return; }
    fgrname(gr, nm.as_mut_ptr(), VNMAX as i32);
    let isk = fgrkname(gr, knm.as_mut_ptr(), 40);
    for pass in 0..2 {
        if done { break; }
        for i in 0..nprdir as usize {
            let d = &mut prdir[i];
            if (!eq(d.var.as_ptr(), nm.as_ptr()) && !(isk && eq(d.var.as_ptr(), knm.as_ptr()))) || !fmine(d.func.as_ptr(), fnp) { continue; }
            let lv = if isk && eq(d.var.as_ptr(), knm.as_ptr()) { knm.as_ptr() } else { nm.as_ptr() };
            if pass == 0 { d.seen += 1; }
            if done || !fpicks(d.nth, d.seen, pass) { continue; }
            done = true;
            let pr = rd(gr + 0xc) as i32;
            let nw = if d.mode == 1 { 0x7fffff00 - i as i32 } else if d.mode == 2 { -0x7fffff00 - i as i32 } else if d.mode == 4 { pr } else { d.val };
            wr(gr + 0xc, nw as DWORD);
            out!("# c2force %d prio %s %s gr %x web %x nrefs %d benefit %d prio %d -> %d #%d\n", d.n, fnp, lv, gr,
                 rd(gr + 0x1c), rd(gr + 0x24) as i32, rd(gr + 0x40) as i32, pr, nw, d.seen);
        }
    }
}

/* c2force riscify (cl 13.10 only): see the C's comment. */
const MAXRG: usize = 256;
#[repr(C)]
struct RGDir { n: i32, func: [u8; FNMAX], k: i32, reg: i32 }   /* reg: 0 none, else c2's number (eax 1 .. edi 8) */
static mut rgdir: [RGDir; MAXRG] = unsafe { core::mem::zeroed() };
static mut nrgdir: i32 = 0;
static mut FGHOOKID: i32 = -1;
static mut FGHOOK: i32 = -1;
static mut FGCUR: DWORD = 0;
static mut FGLIST: DWORD = 0;
static mut FGCNT: DWORD = 0;
static mut fgbusy: DWORD = 0;
static mut fgbyte: DWORD = 0;
static mut fgcur0: DWORD = 0;
static mut fgcalls: i32 = 0;
static mut fgfn: [u8; FNMAX] = [0; FNMAX];
unsafe fn rgload(line: *mut u8, n: i32) {           /* riscify FUNC K REG|none */
    let mut fn_ = [0u8; FNMAX];
    let mut w = [0u8; 16];
    let mut k: i32 = 0;
    cstrip(line);
    if nrgdir as usize >= MAXRG || sscanf(line, z!("riscify %1023s %d %15s"), fn_.as_mut_ptr(), &mut k, w.as_mut_ptr()) != 3 || k < 1
        || (!eq(w.as_ptr(), z!("none")) && (fregnum(w.as_ptr()) < 1 || fregnum(w.as_ptr()) > 8)) { out!("# c2force %d bad\n", n); return; }
    let d = &mut rgdir[nrgdir as usize];
    nrgdir += 1;
    *d = core::mem::zeroed();
    d.n = n; strcpy(d.func.as_mut_ptr(), fn_.as_ptr()); d.k = k; d.reg = if !eq(w.as_ptr(), z!("none")) { fregnum(w.as_ptr()) } else { 0 };
    out!("# c2force %d directive riscify %s %d %s\n", n, d.func.as_ptr(), d.k, w.as_ptr());
}
unsafe fn fgentry(_r: *mut Regs, stk: *mut u32) {        /* GetReg's entry: what its answer depends on */
    let mut fn_ = [0u8; FNMAX];
    let mut p: DWORD = 0;
    if fcurname(fn_.as_mut_ptr(), FNMAX as i32) == 0 { fn_[0] = 0; }
    if !eq(fn_.as_ptr(), fgfn.as_ptr()) { strcpy(fgfn.as_mut_ptr(), fn_.as_ptr()); fgcalls = 0; }
    fgcalls += 1;
    fgbusy = 0;
    if readd(*stk.add(1), &mut p) && p != 0 && rd(p) == 0 { fgbusy = rd(p + 8); }   /* the set's first node, chunk 0 */
    fgbyte = *stk.add(2);
    fgcur0 = rd(FGCUR + delta);
}
unsafe fn force_getreg_exit(r: *mut Regs) {          /* GetReg's return: eax the register (0 none) */
    let got = (*r).eax as i32;
    let mut idx = -1;
    let mut cnt = rd(FGCNT + delta) as i32;
    let mut why: *const u8 = null();
    if cnt < 1 || cnt > 8 { cnt = 8; }
    let fg = fgfn.as_ptr();
    for i in 0..nrgdir as usize {
        let d = &rgdir[i];
        if d.k != fgcalls || !fmine(d.func.as_ptr(), fg) { continue; }
        for j in 0..8u32 {
            let e = rd(FGLIST + delta + 4 * j);
            if e == 0 { break; }
            if e as i32 == d.reg { idx = j as i32; }
        }
        if d.reg == got { why = z!(""); }
        else if d.reg == 0 { why = null(); }
        else if idx < 0 { why = z!("reserved (not in _IntPhysRegs: ebx / ebp not available to this function)"); }
        else if (fgbusy >> d.reg & 1) != 0 { why = z!("busy (live there: in GetReg's busy set)"); }
        else if fgbyte != 0 && d.reg > 4 { why = z!("byte (a byte value: eax, ecx, edx or ebx only)"); }
        else if fgcur0 as i32 == cnt - 1 && got != 0 {
            why = z!("reset (the first call of its block: the cursor is at its reset, so GetReg's answer is fixed; no history gives another register)");
        }
        let gotn = if got != 0 { fregname(got) } else { z!("none") };
        if !why.is_null() && *why == 0 {
            out!("# c2force %d same %s riscify call %d busy %x byte %d cursor %d got %s\n", d.n, fg, fgcalls, fgbusy,
                 (fgbyte != 0) as i32, fgcur0 as i32, gotn);
        } else if !why.is_null() {
            let wantn = fregname(d.reg);
            let gotn = if got != 0 { fregname(got) } else { z!("none") };
            out!("# c2force %d refused %s riscify call %d busy %x byte %d cursor %d got %s want %s: %s\n", d.n, fg,
                 fgcalls, fgbusy, (fgbyte != 0) as i32, fgcur0 as i32, gotn, wantn, why);
        } else {
            (*r).eax = d.reg as DWORD;
            wr(FGCUR + delta, if d.reg != 0 { idx as DWORD } else { fgcur0 });   /* as GetReg leaves it */
            let to = if d.reg != 0 { fregname(d.reg) } else { z!("none") };
            out!("# c2force %d applied %s riscify call %d busy %x byte %d cursor %d got %s -> %s\n", d.n, fg, fgcalls,
                 fgbusy, (fgbyte != 0) as i32, fgcur0 as i32, gotn, to);
        }
        return;
    }
}

/* c2force cross-block placement (tailmerge, codemotion, ...): see the C's comment. */
const MAXFL: usize = 512;
const MAXSITE: usize = 4096;
#[repr(C)]
struct FLDir { n: i32, func: [u8; FNMAX], kind: i32, a: i32, b: i32, nth: i32, on: i32, hits: i32 }   /* kind -1 flowlog */
static mut fldir: [FLDir; MAXFL] = unsafe { core::mem::zeroed() };
static mut nfldir: i32 = 0;
static flkn: [&[u8]; 6] = [b"tailmerge\0", b"codemotion\0", b"blockmove\0", b"headmerge\0", b"ftail\0", b"crossjump\0"];
static mut flpoint: [i32; MAXHOOK] = [0; MAXHOOK];
static mut flret: [i32; MAXHOOK] = [0; MAXHOOK];
static mut flloc: [[FLoc; 3]; MAXHOOK] = [[FLOC0; 3]; MAXHOOK];
static mut fljt: [DWORD; MAXHOOK] = [0; MAXHOOK];
static mut flcopy: [DWORD; MAXHOOK] = [0; MAXHOOK];
static mut flstub: [DWORD; MAXHOOK] = [0; MAXHOOK];
static mut fltm1: DWORD = 0;
static mut fltm2: DWORD = 0;
#[repr(C)]
#[derive(Clone, Copy)]
struct FLSite { kind: i32, t1: DWORD, t2: DWORD, a: i32, b: i32, k: i32 }
static mut flsite: [FLSite; MAXSITE] = unsafe { core::mem::zeroed() };
static mut nflsite: i32 = 0;
static mut flfull: i32 = 0;
static mut flfunc: [u8; 1024] = [0; 1024];
unsafe fn flload(line: *mut u8, n: i32) {           /* KIND FUNC SITE on|off | flowlog FUNC */
    let mut kw = [0u8; 16];
    let mut fn_ = [0u8; FNMAX];
    let mut site = [0u8; 64];
    let mut oo = [0u8; 8];
    cstrip(line);
    oo[0] = 0;
    let na = sscanf(line, z!("%15s %1023s %63s %7s"), kw.as_mut_ptr(), fn_.as_mut_ptr(), site.as_mut_ptr(), oo.as_mut_ptr());
    if nfldir as usize >= MAXFL { out!("# c2force %d bad (too many flow lines: at most %d)\n", n, MAXFL as i32); return; }
    if na < 2 { out!("# c2force %d bad\n", n); return; }
    let d = &mut fldir[nfldir as usize];
    *d = core::mem::zeroed();
    d.n = n; strcpy(d.func.as_mut_ptr(), fn_.as_ptr()); d.kind = -1; d.b = -1;
    if !eq(kw.as_ptr(), z!("flowlog")) {
        let mut k = 0;
        while k < 6 && !eq(kw.as_ptr(), flkn[k].as_ptr()) { k += 1; }
        if k == 6 || na != 4 || (!eq(oo.as_ptr(), z!("on")) && !eq(oo.as_ptr(), z!("off"))) { out!("# c2force %d bad\n", n); return; }
        d.kind = k as i32; d.on = eq(oo.as_ptr(), z!("on")) as i32;
        let mut p = site.as_mut_ptr();
        if *p == b'L' || *p == b'l' { p = p.add(1); }
        d.a = strtol(p, &mut p, 10);
        if *p == b',' { p = p.add(1); if *p == b'L' || *p == b'l' { p = p.add(1); } d.b = strtol(p, &mut p, 10); }
        if *p == b'#' { d.nth = strtol(p.add(1), &mut p, 10); }
        if *p != 0 || (d.on != 0 && k >= 2) || (k == 0 && d.b < 0) { out!("# c2force %d bad\n", n); return; }
        if d.b >= 0 && d.b < d.a { let t = d.a; d.a = d.b; d.b = t; }
        out!("# c2force %d directive %s %s %s %s\n", n, kw.as_ptr(), fn_.as_ptr(), site.as_ptr(), oo.as_ptr());
    } else {
        out!("# c2force %d directive flowlog %s\n", n, fn_.as_ptr());
    }
    nfldir += 1;
}
unsafe fn flsiteof(kind: i32, mut t1: DWORD, mut t2: DWORD) -> i32 {   /* the site (index) of these tuples, numbered on first sight */
    let mut a = if t1 != 0 { (rd(t1 + LLINE as u32) & 0xffff) as i32 } else { -1 };
    let mut b = if t2 != 0 { (rd(t2 + LLINE as u32) & 0xffff) as i32 } else { -1 };
    let mut k = 1;
    if t2 != 0 && b < a { core::mem::swap(&mut a, &mut b); core::mem::swap(&mut t1, &mut t2); }
    for i in 0..nflsite as usize {
        let s = &flsite[i];
        if s.kind != kind { continue; }
        if s.t1 == t1 && s.t2 == t2 { return i as i32; }
        if s.a == a && s.b == b { k += 1; }
    }
    if nflsite as usize >= MAXSITE {               /* said once per function; a directive past it is not reached */
        if flfull == 0 { out!("# c2force flow %s: more than %d sites, the rest not named\n", flfunc.as_ptr(), MAXSITE as i32); }
        flfull = 1;
        return -1;
    }
    flsite[nflsite as usize] = FLSite { kind, t1, t2, a, b, k };
    nflsite += 1;
    nflsite - 1
}
unsafe fn flname(i: i32, buf: *mut u8) -> *const u8 {
    let s = &flsite[i as usize];
    if s.b >= 0 { sprintf(buf, z!("L%d,L%d#%d"), s.a, s.b, s.k); }
    else { sprintf(buf, z!("L%d#%d"), s.a, s.k); }
    buf
}
unsafe fn flfind(kind: i32, i: i32) -> *mut FLDir {
    let s = flsite[i as usize];
    for q in 0..nfldir as usize {
        let d = &mut fldir[q];
        if d.kind != kind || !fmine(d.func.as_ptr(), flfunc.as_ptr()) || d.a != s.a || d.b != s.b { continue; }
        if d.nth != 0 && d.nth != s.k { continue; }
        return d;
    }
    null_mut()
}
static mut flfsite: [i32; MAXDEPTH] = [0; MAXDEPTH];   /* the site of a frame set up by flframe */
static mut flframe_hint: i32 = 0;
unsafe fn flframe(h: i32, site: i32, stk: *mut u32) {  /* the return address of this call goes through an exit stub */
    let esp0 = stk as DWORD;
    let tid = GetCurrentThreadId();
    let me = thr() as usize;
    for k in 0..MAXDEPTH {                         /* this thread's frames abandoned by longjmp */
        if frames[k].tid == tid && frames[k].esp <= esp0 { frames[k].tid = 0; tdep[me] -= 1; }
    }
    let mut k = 0;
    while k < MAXDEPTH && frames[(flframe_hint as usize + k) % MAXDEPTH].tid != 0 { k += 1; }
    if k < MAXDEPTH {
        let slot = (flframe_hint as usize + k) % MAXDEPTH;
        let f = &mut frames[slot];
        flframe_hint = slot as i32 + 1;
        f.hook = h; f.esp = esp0; f.ret = *stk; f.tid = tid; f.d = tdep[me];
        f.save = [0; NSAVE];
        flfsite[slot] = site;
        *stk = exits.add(10 * slot) as DWORD;
        tdep[me] += 1;
    }
}
unsafe fn flexit(_f: *mut Frame, slot: i32, r: *mut Regs) {   /* a skippable call returned: what it did at its site */
    let mut nm = [0u8; 48];
    let i = flfsite[slot as usize];
    if i < 0 || i >= nflsite { return; }
    out!("# c2force flow %s %s %s call %x\n", flfunc.as_ptr(), flkn[flsite[i as usize].kind as usize].as_ptr(), flname(i, nm.as_mut_ptr()), (*r).eax);
}
unsafe fn force_flow(h: i32, r: *mut Regs, stk: *mut u32) {
    let mut fn_ = [0u8; 1024];
    let mut nm = [0u8; 48];
    let hu = h as usize;
    let pt = flpoint[hu];
    let mut any = false;
    let (i, kind);
    let l1 = flocp(&flloc[hu][0], r, stk);
    let l2 = flocp(&flloc[hu][1], r, stk);
    let l3 = flocp(&flloc[hu][2], r, stk);
    if flret[hu] >= 0 { fljt[hu] = flcopy[hu]; }    /* by default the call runs */
    if nfldir == 0 || fcurname(fn_.as_mut_ptr(), 1024) == 0 { return; }
    let fnp = fn_.as_ptr();
    if !eq(fnp, flfunc.as_ptr()) { strcpy(flfunc.as_mut_ptr(), fnp); nflsite = 0; flfull = 0; fltm1 = 0; fltm2 = 0; }
    for q in 0..nfldir as usize { if fmine(fldir[q].func.as_ptr(), fnp) { any = true; } }
    if !any { return; }
    match pt {
        1 => { fltm1 = ld(l1); fltm2 = ld(l2); return; }
        2 | 3 => { kind = 0; i = flsiteof(0, fltm1, fltm2); }
        4 => { kind = 1; i = flsiteof(1, ld(l3), 0); }
        5 => { kind = 2; i = flsiteof(2, if rb(ld(l1) + LKIND as u32) == 0x12 || ld(l2) == 0 { ld(l1) } else { ld(l2) }, 0); }
        6 => { kind = 3; i = flsiteof(3, ld(l1), 0); }
        7 => { kind = 3; i = flsiteof(3, ld(l1), ld(l2)); }
        8 => { kind = 4; i = flsiteof(4, ld(l1), 0); }
        9 => { kind = 5; i = flsiteof(5, ld(l1), 0); }
        _ => return,
    }
    if i < 0 { return; }
    let d = flfind(kind, i);
    flname(i, nm.as_mut_ptr());
    let kn = flkn[kind as usize].as_ptr();
    let nmp = nm.as_ptr();
    if pt == 2 {
        let m = ld(l1) as i32;
        out!("# c2force flow %s %s %s walk %d\n", fnp, kn, nmp, m);
        if !d.is_null() && (*d).on == 0 && m > 0 {
            st(l1, 0);
            out!("# c2force %d applied %s %s %s off: %d matched instruction(s) not merged\n", (*d).n, fnp, kn, nmp, m);
        } else if !d.is_null() && (*d).on == 0 { out!("# c2force %d same %s %s %s off: nothing matched\n", (*d).n, fnp, kn, nmp); }
    } else if pt == 3 || pt == 4 {
        let sz = ld(l1) as i32;
        let lim = if pt == 3 { if ld(l2) != 0 { 20 } else { 2 } } else { ld(l2) as i32 };
        out!("# c2force flow %s %s %s size %d limit %d\n", fnp, kn, nmp, sz, lim);
        /* the tail merge goes ahead when size + credit > limit; the copy when size <= limit */
        if !d.is_null() && (*d).on != 0 && pt == 3 && sz <= lim {
            st(l1, (lim + 1) as DWORD);
            out!("# c2force %d applied %s %s %s on: size %d <= %d, merged\n", (*d).n, fnp, kn, nmp, sz, lim);
        } else if !d.is_null() && (*d).on != 0 && pt == 4 && sz > lim {
            st(l1, 0);
            out!("# c2force %d applied %s %s %s on: size %d > %d, copied\n", (*d).n, fnp, kn, nmp, sz, lim);
        } else if !d.is_null() && (*d).on == 0 && pt == 4 && sz <= lim {
            st(l1, (lim + 1) as DWORD);
            out!("# c2force %d applied %s %s %s off: size %d <= %d, not copied\n", (*d).n, fnp, kn, nmp, sz, lim);
        } else if !d.is_null() {
            out!("# c2force %d same %s %s %s %s: size %d %s %d\n", (*d).n, fnp, kn, nmp, if (*d).on != 0 { z!("on") } else { z!("off") },
                 sz, if sz <= lim { z!("<=") } else { z!(">") }, lim);
        }
    } else {
        if !d.is_null() && (*d).on == 0 && flret[hu] >= 0 {
            fljt[hu] = flstub[hu]; (*r).eax = 0;
            out!("# c2force %d applied %s %s %s off: the call returns 0\n", (*d).n, fnp, kn, nmp);
        }
        flframe(h, i, stk);                       /* its return value is logged at the exit (flexit) */
    }
}

/* c2force inline decisions (docs/c2/c2force.md "Inline", docs/c2/inline.md): see the C's comment. */
const MAXIN: usize = 512;
const MAXISEG: usize = 32;
const MAXIDEP: usize = 64;
const INHASH: usize = 16384;
#[repr(C)]
struct INDir { n: i32, func: [u8; FNMAX], yes: i32, nseg: i32, plain: i32, log: i32, path: [u8; 4096], seg: [*mut u8; MAXISEG], k: [i32; MAXISEG] }
static mut indir: [INDir; MAXIN] = unsafe { core::mem::zeroed() };
static mut nindir: i32 = 0;
static mut inpt: [i32; MAXHOOK] = [0; MAXHOOK];
static mut incand: FLoc = FLOC0;
static mut innloc: FLoc = FLOC0;
static mut INNODE: i32 = 0x99;
static mut INFL: i32 = 0x69;
static mut inprobe: i32 = 0;
static mut INLEAF: i32 = 0x28;
static mut INKIND: i32 = 8;
static mut INSYM: i32 = 0x18;
static mut INC1: i32 = 0x18;
static mut INC2: i32 = 8;
static mut INC3: i32 = 0;
static mut INSDEP: i32 = 2;
static mut INSLIM: i32 = 3;
#[repr(C)]
struct InSite { depth: i32, lim: i32, dir: i32, node: i32, icgd: i32, sict: i32, fyes: i32, fno: i32, seq: i32, past: i32 }
#[repr(C)]
struct InThr {                                   /* one thread's inline state */
    top: [u8; FNMAX], on: i32,
    lname: [[u8; FNMAX]; MAXIDEP + 1], lk: [i32; MAXIDEP + 1], lh: [u64; MAXIDEP + 1], line1: [i32; MAXIDEP + 1],
    key: [u64; INHASH], cnt: [i32; INHASH], used: [i32; INHASH], nused: i32, full: i32,
    stk: [InSite; MAXDEPTH], nstk: i32, seq: i32,
}
static mut inthr: [*mut InThr; MAXTHR] = [null_mut(); MAXTHR];
unsafe fn inme(alloc: bool) -> *mut InThr {      /* the calling thread's state (under the hooks' lock) */
    let me = thr() as usize;
    if inthr[me].is_null() && alloc { inthr[me] = HeapAlloc(GetProcessHeap(), 8, core::mem::size_of::<InThr>()) as *mut InThr; }
    inthr[me]
}
unsafe fn inload(line: *mut u8, n: i32) {           /* inline FUNC PATH yes|no | inlinelog FUNC */
    let mut kw = [0u8; 16];
    let mut w: [*mut u8; 4] = [null_mut(); 4];
    let mut nw = 0usize;
    cstrip(line);                                  /* '#k' in PATH is not a comment: one after a blank is */
    let mut p = strtok(line, z!(" \t\r\n"));
    while !p.is_null() && nw < 4 { w[nw] = p; nw += 1; p = strtok(null_mut(), z!(" \t\r\n")); }
    if nindir as usize >= MAXIN { out!("# c2force %d bad (too many inline lines: at most %d)\n", n, MAXIN as i32); return; }
    if nw < 2 { out!("# c2force %d bad\n", n); return; }
    strncpy(kw.as_mut_ptr(), w[0], 15); kw[15] = 0;
    if strlen(w[1]) > FNMAX - 1 { out!("# c2force %d bad (FUNC longer than %d characters)\n", n, FNMAX as i32 - 1); return; }
    let d = &mut indir[nindir as usize];
    *d = core::mem::zeroed();
    d.n = n; strcpy(d.func.as_mut_ptr(), w[1]);
    if eq(kw.as_ptr(), z!("inlinelog")) {
        if nw != 2 { out!("# c2force %d bad\n", n); return; }
        d.log = 1; nindir += 1;
        out!("# c2force %d directive inlinelog %s\n", n, d.func.as_ptr());
        return;
    }
    if nw != 4 || (!eq(w[3], z!("yes")) && !eq(w[3], z!("no"))) { out!("# c2force %d bad\n", n); return; }
    if strlen(w[2]) > 4096 - 1 { out!("# c2force %d bad (a PATH longer than %d characters)\n", n, 4095); return; }
    d.yes = eq(w[3], z!("yes")) as i32;
    strcpy(d.path.as_mut_ptr(), w[2]);
    let mut p = d.path.as_mut_ptr();
    while !p.is_null() && *p != 0 {               /* NAME[#k] segments, '/' between */
        let e = strchr(p, b'/' as i32);
        if !e.is_null() { *e = 0; }
        if d.nseg as usize >= MAXISEG { out!("# c2force %d bad (a PATH of more than %d sites)\n", n, MAXISEG as i32); return; }
        let k = strchr(p, b'#' as i32);
        d.k[d.nseg as usize] = 0;
        if !k.is_null() {
            *k = 0; d.k[d.nseg as usize] = atoi(k.add(1));
            if d.k[d.nseg as usize] < 1 { out!("# c2force %d bad (#k from 1)\n", n); return; }
        }
        if *p == 0 || strlen(p) > FNMAX - 1 { out!("# c2force %d bad (a callee name empty or longer than %d characters)\n", n, FNMAX as i32 - 1); return; }
        d.seg[d.nseg as usize] = p; d.nseg += 1;
        p = if !e.is_null() { e.add(1) } else { null_mut() };
    }
    if d.nseg == 0 { out!("# c2force %d bad\n", n); return; }
    d.plain = (d.nseg == 1 && d.k[0] == 0) as i32;
    out!("# c2force %d directive inline %s %s %s\n", n, d.func.as_ptr(), w[2], w[3]);
    nindir += 1;
}
unsafe fn infnv(mut h: u64, mut s: *const u8, k: i32) -> u64 {
    while *s != 0 { h ^= *s as u64; s = s.add(1); h = h.wrapping_mul(0x100000001b3); }
    h ^= 0xff; h = h.wrapping_mul(0x100000001b3);
    h ^= k as i64 as u64; h = h.wrapping_mul(0x100000001b3);
    h
}
unsafe fn inbump(t: &mut InThr, key: u64) -> i32 {   /* sites so far with this enclosing chain and callee (+1) */
    let mut q = ((key ^ (key >> 29)) as u32 as usize) & (INHASH - 1);
    for _ in 0..INHASH {
        if t.cnt[q] != 0 && t.key[q] == key { t.cnt[q] += 1; return t.cnt[q]; }
        if t.cnt[q] == 0 {
            if t.nused as usize >= INHASH / 2 { t.full = 1; return 0; }
            t.key[q] = key; t.cnt[q] = 1; t.used[t.nused as usize] = q as i32; t.nused += 1;
            return 1;
        }
        q = (q + 1) & (INHASH - 1);
    }
    0
}
unsafe fn infind(t: &InThr, dep: i32) -> i32 {             /* the line that decides this site (lname/lk 1..dep), or -1 */
    for pass in 0..2 {
        for q in 0..nindir as usize {
            let d = &indir[q];
            if d.log != 0 || !fmine(d.func.as_ptr(), t.top.as_ptr()) || d.plain != pass { continue; }
            if d.plain != 0 { if fmine(d.seg[0], t.lname[dep as usize].as_ptr()) { return q as i32; } continue; }
            if d.nseg != dep { continue; }
            let mut i = 0usize;
            while i < dep as usize && fmine(d.seg[i], t.lname[i + 1].as_ptr()) && (d.k[i] == 0 || d.k[i] == t.lk[i + 1]) { i += 1; }
            if i == dep as usize { return q as i32; }
        }
    }
    -1
}
unsafe fn inpath(t: &InThr, dep: i32, buf: *mut u8, max: i32) -> *const u8 {
    let mut m = 0i32;
    *buf = 0;
    let mut i = 1;
    while i <= dep && m < max - 40 {
        m += snp!(buf.add(m as usize), max - m - 1, "%s%s#%d", if i > 1 { z!("/") } else { z!("") }, t.lname[i as usize].as_ptr(), t.lk[i as usize]);
        i += 1;
    }
    *buf.add(max as usize - 1) = 0;
    buf
}
static mut inframe_hint: i32 = 0;
unsafe fn inframe(h: i32, stk: *mut u32) {           /* the return of this call goes through an exit stub (inexit) */
    let esp0 = stk as DWORD;
    let tid = GetCurrentThreadId();
    let me = thr() as usize;
    for k in 0..MAXDEPTH {
        if frames[k].tid == tid && frames[k].esp <= esp0 { frames[k].tid = 0; tdep[me] -= 1; }
    }
    let mut k = 0;
    while k < MAXDEPTH && frames[(inframe_hint as usize + k) % MAXDEPTH].tid != 0 { k += 1; }
    if k < MAXDEPTH {
        let slot = (inframe_hint as usize + k) % MAXDEPTH;
        let f = &mut frames[slot];
        inframe_hint = slot as i32 + 1;
        f.hook = h; f.esp = esp0; f.ret = *stk; f.tid = tid; f.d = tdep[me];
        f.save = [0; NSAVE];
        *stk = exits.add(10 * slot) as DWORD;
        tdep[me] += 1;
    }
}
unsafe fn force_inline(h: i32, r: *mut Regs, stk: *mut u32) {
    let pt = inpt[h as usize];
    let tp = inme(pt == 1 && nindir != 0);
    if tp.is_null() { return; }
    let t = &mut *tp;
    if pt == 1 {                                 /* Inline's entry: a new function; its sites are numbered afresh */
        for q in 0..t.nused as usize { t.cnt[t.used[q] as usize] = 0; }
        t.nused = 0; t.full = 0; t.nstk = 0; t.on = 0; t.seq = 0;
        if fcurname(t.top.as_mut_ptr(), FNMAX as i32) == 0 { t.top[0] = 0; return; }
        for q in 0..nindir as usize {
            if fmine(indir[q].func.as_ptr(), t.top.as_ptr()) || (indir[q].log != 0 && eq(indir[q].func.as_ptr(), z!("*"))) { t.on = 1; }
        }
        return;
    }
    if t.on == 0 { return; }
    if pt == 4 {                                 /* ConsiderCandidate: a site begins (SICT names it) */
        if t.nstk as usize >= MAXDEPTH { return; }
        let s = &mut t.stk[t.nstk as usize];
        t.nstk += 1;
        *s = core::mem::zeroed();
        s.depth = -1; s.dir = -1; s.icgd = -1; s.sict = -1;
        inframe(h, stk);
        return;
    }
    if pt == 2 {                                 /* SICT: the site's callee and depth */
        let cand = ld(flocp(&incand, r, stk));
        let tup = rd(cand + 4);
        let leaf_ = rd(tup + INLEAF as u32);
        let dep = *stk.add(INSDEP as usize) as i32;
        if t.nstk == 0 { return; }
        let si = t.nstk as usize - 1;
        if t.stk[si].depth != -1 || dep < 1 || dep > MAXIDEP as i32 || t.full != 0 { return; }
        let du = dep as usize;
        let sym = if rb(leaf_ + INKIND as u32) == 4 { rd(leaf_ + INSYM as u32) } else { rd(rd(rd(leaf_ + INC1 as u32) + INC2 as u32) + INC3 as u32) };
        let nm = if sym != 0 { rd(sym + 4) } else { 0 };
        if nm == 0 || rstr(nm, t.lname[du].as_mut_ptr(), FNMAX as i32) == 0 { strcpy(t.lname[du].as_mut_ptr(), z!("?")); }
        let key = infnv(if dep > 1 { t.lh[du - 1] } else { 0xcbf29ce484222325 }, t.lname[du].as_ptr(), 0);
        t.lk[du] = inbump(t, key);
        if t.lk[du] == 0 {
            if t.full != 0 { out!("# c2force inline %s: more than %d sites, the rest not named\n", t.top.as_ptr(), (INHASH / 2) as i32); }
            return;
        }
        t.lh[du] = infnv(key, z!(""), t.lk[du]);
        t.line1[du] = (rd(tup + LLINE as u32) & 0xffff) as i32;  /* the call's line (relative to the function) */
        t.seq += 1;
        let seqv = t.seq;
        let dir = infind(t, dep);
        let s = &mut t.stk[si];
        s.depth = dep; s.lim = *stk.add(INSLIM as usize) as i32; s.seq = seqv;
        s.node = (sym != 0 && rd(sym + INNODE as u32) != 0 && (rd(sym + INFL as u32) & 2) != 0 && (rd(sym + INFL as u32) & 0x10) == 0) as i32;
        s.dir = dir;
        inframe(h, stk);
        return;
    }
    if pt == 5 && t.nstk != 0 && t.stk[t.nstk as usize - 1].depth > 0 {   /* SICT past its depth tests */
        let s = &mut t.stk[t.nstk as usize - 1];
        s.past = 1; s.node = (ld(flocp(&innloc, r, stk)) != 0) as i32;
        return;
    }
    if pt == 3 && t.nstk != 0 && t.stk[t.nstk as usize - 1].depth > 0 { inframe(h, stk); }   /* the cost model */
}
unsafe fn inexit(h: i32, r: *mut Regs) {
    let pt = inpt[h as usize];
    let tp = inme(false);
    let mut pb = [0u8; 8192];
    if tp.is_null() || (*tp).nstk == 0 { return; }
    let t = &mut *tp;
    let si = t.nstk as usize - 1;
    if pt == 3 {                                 /* InlCallGraphDecision returned: `yes` overrides a cost-model no */
        let s = &mut t.stk[si];
        s.icgd = ((*r).eax != 0) as i32;
        if s.dir >= 0 && indir[s.dir as usize].yes != 0 && (*r).eax == 0 { (*r).eax = 1; s.fyes = 1; }
        return;
    }
    if pt == 2 {                                 /* SICT returned: `no` keeps the call */
        let s = &mut t.stk[si];
        s.sict = ((*r).eax != 0) as i32;
        if s.dir >= 0 && indir[s.dir as usize].yes == 0 && (*r).eax != 0 { (*r).eax = 0; s.fno = 1; }
        return;
    }
    if pt == 4 {                                 /* ConsiderCandidate returned: the site's outcome */
        let fin = (*r).eax != 0;
        t.nstk -= 1;
        let s = &t.stk[si];
        let own = if s.fyes != 0 { 0 } else { s.sict };
        if s.depth < 1 { return; }
        let pbp = inpath(t, s.depth, pb.as_mut_ptr(), 8192);
        let top = t.top.as_ptr();
        out!("# c2force inline-site %s %d %s depth %d limit %d line %d cost %s sict %d -> %s\n", top, s.seq, pbp,
             s.depth, s.lim, t.line1[1], if s.icgd < 0 { z!("-") } else if s.icgd != 0 { z!("yes") } else { z!("no") }, own,
             if fin { z!("inline") } else { z!("call") });
        if s.dir >= 0 {
            let d = &indir[s.dir as usize];
            if d.yes == 0 && s.fno != 0 {
                out!("# c2force %d applied %s inline %s no: c2 inlines it (%s), kept a call\n", d.n, top, pbp,
                     if s.icgd > 0 { z!("the cost model said yes") } else { z!("before the cost model: __forceinline") });
            } else if d.yes == 0 {
                out!("# c2force %d same %s inline %s no: already a call (c2's own choice)\n", d.n, top, pbp);
            } else if fin && s.fyes != 0 {
                out!("# c2force %d applied %s inline %s yes: inlined (the cost model said no)\n", d.n, top, pbp);
            } else if fin {
                out!("# c2force %d same %s inline %s yes: c2 inlines it already\n", d.n, top, pbp);
            } else if own != 0 || s.fyes != 0 {
                out!("# c2force %d refused %s inline %s yes: later: a test after the cost model kept the call (GetCandidateInsertionPoint / GetInlinee / ShouldInlineInlinee / InlineInlinee: _alloca, the callee's frame size, ...)\n",
                     d.n, top, pbp);
            } else if if inprobe != 0 { s.past == 0 } else { s.node != 0 } {
                out!("# c2force %d refused %s inline %s yes: depth: rejected before the cost model (depth %d, limit %d: #pragma inline_depth, or the recursion limit%s)\n",
                     d.n, top, pbp, s.depth, s.lim, if inprobe != 0 { z!("; or a dllimport callee") } else { z!("") });
            } else if inprobe != 0 && s.node != 0 {
                out!("# c2force %d refused %s inline %s yes: budget: rejected before the cost model (the caller's IL is past c2's inlining budget)\n",
                     d.n, top, pbp);
            } else {
                out!("# c2force %d refused %s inline %s yes: il-path: the callee is not compiled yet (a call-graph back edge%s): c2 decides on its IL size and a dllimport test, which are not forced\n",
                     d.n, top, pbp, if inprobe != 0 { z!(", or its bottom-up information not deterministic to read on this thread") } else { z!("") });
            }
        }
    }
}

/* c2force scratch picks (ticket T32): see the C's comment. */
const MAXFC: usize = 512;
#[repr(C)]
struct FCDir { n: i32, func: [u8; FNMAX], tmp: u32, nth: i32, reg: i32, keep: i32, seen: i32 }
static mut fcdir: [FCDir; MAXFC] = unsafe { core::mem::zeroed() };
static mut nfcdir: i32 = 0;
static mut FCHOOKID: i32 = -1;
static mut FCHOOK: i32 = -1;
static mut fctmp: FLoc = FLOC0;
static mut fcleaf: FLoc = FLOC0;
static mut FC_REGMAP: DWORD = 0;
static mut FC_AVAIL: DWORD = 0;
static mut FC_CONF: DWORD = 0;
static mut FC_REGSYM: DWORD = 0;
static mut FC_NEXT: DWORD = 0;
static mut FC_LIST: DWORD = 0;
static mut fcstride: DWORD = 0;
static mut fcfunc: [u8; 1024] = [0; 1024];
unsafe fn fcload(line: *mut u8, n: i32) {           /* scratch FUNC tN[#k] REG [keep] */
    let mut fn_ = [0u8; FNMAX];
    let mut t = [0u8; 64];
    let mut rg = [0u8; 16];
    let mut kw = [0u8; 16];
    cstrip(line);
    kw[0] = 0;
    let na = sscanf(line, z!("scratch %1023s %63s %15s %15s"), fn_.as_mut_ptr(), t.as_mut_ptr(), rg.as_mut_ptr(), kw.as_mut_ptr());
    if nfcdir as usize >= MAXFC || na < 3 || t[0] != b't' || !t[1].is_ascii_digit() || (na == 4 && !eq(kw.as_ptr(), z!("keep"))) {
        out!("# c2force %d bad\n", n); return;
    }
    let d = &mut fcdir[nfcdir as usize];
    *d = core::mem::zeroed();
    d.n = n; strcpy(d.func.as_mut_ptr(), fn_.as_ptr());
    let mut h: *mut u8 = null_mut();
    d.tmp = strtoul(t.as_ptr().add(1), &mut h, 10);
    d.nth = if *h == b'#' { atoi(h.add(1)) } else { 0 };
    d.reg = fregnum(rg.as_ptr());
    d.keep = (na == 4) as i32;
    if d.reg < 1 || d.reg > 8 { out!("# c2force %d bad\n", n); return; }
    nfcdir += 1;
    out!("# c2force %d directive scratch %s t%lu %d %s%s\n", n, d.func.as_ptr(), d.tmp, d.nth, fregname(d.reg), if d.keep != 0 { z!(" keep") } else { z!("") });
}
unsafe fn fcsym(reg: i32) -> DWORD {                     /* &_RegSym[reg]: the entry whose +0x1c is reg (stride found once) */
    let b = FC_REGSYM + delta;
    if fcstride == 0 {
        let mut s = 0x20u32;
        while s <= 0x100 {
            if rd(b + s + 0x1c) == 1 && rd(b + 2 * s + 0x1c) == 2 && rd(b + 3 * s + 0x1c) == 3 { fcstride = s; break; }
            s += 4;
        }
    }
    if fcstride != 0 { b + fcstride * reg as DWORD } else { 0 }
}
unsafe fn force_scratch(r: *mut Regs, stk: *mut u32) {
    let mut fn_ = [0u8; 1024];
    let mut who = [0u8; 96];
    let mut done = false;
    if nfcdir == 0 || fcurname(fn_.as_mut_ptr(), 1024) == 0 { return; }
    let fnp = fn_.as_ptr();
    if !eq(fnp, fcfunc.as_ptr()) { strcpy(fcfunc.as_mut_ptr(), fnp); for i in 0..nfcdir as usize { fcdir[i].seen = 0; } }
    let tmp = ld(flocp(&fctmp, r, stk));
    let leaf_ = ld(flocp(&fcleaf, r, stk));
    if tmp == 0 { return; }
    let id = rd(tmp + 0x1c);
    for pass in 0..2 {
        if done { break; }
        for i in 0..nfcdir as usize {
            let d = &mut fcdir[i];
            let mut w: *const u8 = null();
            let mut wb = [0u8; 200];
            if d.tmp != id || !fmine(d.func.as_ptr(), fnp) { continue; }
            if pass == 0 { d.seen += 1; }
            if done || !fpicks(d.nth, d.seen, pass) { continue; }
            done = true;
            let ty = if leaf_ != 0 { (rd(leaf_ + 0xa) & 0xffff) as i32 } else { 0 };
            let cur = rd(FC_NEXT + delta);
            let cr = if cur != 0 { rd(cur) as i32 } else { 0 };
            let hold = rd(FC_REGMAP + delta + 4 * d.reg as u32);
            let rs = fcsym(d.reg);
            if rs == 0 { w = z!("layout (_RegSym not found as read: wrong build offsets?)"); }
            else if !((ty >> 12) == 1 || (ty >> 12) == 2 || (ty >> 12) == 6) { w = z!("class (not an integer temp)"); }
            else if d.reg == 5 || rd(FC_AVAIL + delta + 4 * d.reg as u32) == 0 { w = z!("reserved (esp, or not in regAvail: ebx / ebp taken by the function)"); }
            else if (rb(tmp + 5) & 0x80) != 0 && d.reg >= 6 { w = z!("byte (a byte temp: eax ecx edx ebx only)"); }
            else if hold != 0 {
                who[0] = 0;
                if hold == rs { strcpy(who.as_mut_ptr(), z!("a value Color put there, live into the block,")); }
                else if rb(hold + 4) == 3 || rd(hold) == 0 { snp!(who.as_mut_ptr(), 96, "t%lu", rd(hold + 0x1c)); }
                else { fgrname(&hold as *const DWORD as DWORD, who.as_mut_ptr(), 96); }
                who[95] = 0;
                snp!(wb.as_mut_ptr(), 200, "busy (%s holds %s here)", who.as_ptr(), fregname(d.reg)); wb[199] = 0; w = wb.as_ptr();
            }
            else if fsbit(rd(FC_CONF + delta + 4 * d.reg as u32), id as i32) != 0 {
                w = z!("conflict (REG is defined bare, clobbered by a call, or holds a value whose last use comes while the temp lives)");
            }
            let pref = |_: ()| if rd(tmp + 0x30) != 0 { fregname(rd(rd(tmp + 0x30) + 0x1c) as i32) } else { z!("-") };
            if !w.is_null() {
                let c3 = fregname(d.reg);
                let c2 = pref(());
                let c1 = fregname(cr);
                out!("# c2force %d refused %s t%lu #%d cur %s pref %s want %s: %s\n", d.n, fnp, id, d.seen, c1, c2, c3, w);
                continue;
            }
            let c3 = fregname(d.reg);
            let c2 = pref(());
            let c1 = fregname(cr);
            out!("# c2force %d applied %s t%lu #%d cur %s pref %s -> %s%s\n", d.n, fnp, id, d.seen, c1, c2, c3, if d.keep != 0 { z!(" keep") } else { z!("") });
            wr(tmp + 0x30, rs);
            if d.keep == 0 && d.reg <= 3 && FC_LIST != 0 {      /* as a rotation pick of REG: the cursor after it */
                let l = FC_LIST + delta;
                let mut k = 0u32;
                while k < 3 && rd(l + 4 * k) as i32 != d.reg { k += 1; }
                if k < 3 { wr(FC_NEXT + delta, l + 4 * ((k + 1) % 3)); }
            }
        }
    }
}

/* install()'s c2force cfg directives (the C's `else if` chain from fpoint to fslot64); true if `a` was one of them */
unsafe fn install_force(line: *const u8, a: *const u8) -> bool {
    match core::ffi::CStr::from_ptr(a.cast()).to_bytes() {
        b"fpoint" => {                             /* fpoint <hook id> <gr loc> <best loc>..: c2force */
            let mut g = [0u8; 32];
            let mut b = [[0u8; 32]; 4];
            let nb = sscanf(line, z!("fpoint %d %31s %31s %31s %31s %31s"), addr_of_mut!(FHOOKID), g.as_mut_ptr(), b[0].as_mut_ptr(),
                            b[1].as_mut_ptr(), b[2].as_mut_ptr(), b[3].as_mut_ptr()) - 2;
            /* C: a second fpoint line adds to fbest past its 4 entries; here the 5th on is dropped */
            if nb >= 1 && floc(g.as_ptr(), addr_of_mut!(fgr)) {
                for q in 0..nb as usize { if (nfbest as usize) < 4 && floc(b[q].as_ptr(), addr_of_mut!(fbest[nfbest as usize])) { nfbest += 1; } }
            }
            if nfbest == 0 { FHOOKID = -1; }
        }
        b"fpoint64" => {                           /* c2force on x64 (NColor): force_ncol's locations and functions */
            let mut l8 = [[0u8; 32]; 8];
            let mut lnn = [0u8; 32];
            let (mut f1, mut f2, mut f3, mut f4, mut f5, mut f6) = (0u32, 0u32, 0u32, 0u32, 0u32, 0u32);
            let nf = sscanf(line, z!("fpoint64 %d %31s %31s %31s %31s %31s %31s %31s %31s %lx %lx %lx %lx %lx %lx %31s"), addr_of_mut!(FHOOKID),
                            l8[0].as_mut_ptr(), l8[1].as_mut_ptr(), l8[2].as_mut_ptr(), l8[3].as_mut_ptr(), l8[4].as_mut_ptr(),
                            l8[5].as_mut_ptr(), l8[6].as_mut_ptr(), l8[7].as_mut_ptr(), &mut f1, &mut f2, &mut f3, &mut f4, &mut f5,
                            &mut f6, lnn.as_mut_ptr());
            if nf == 14 || nf == 16 {
                for q in 0..8 { if !floc(l8[q].as_ptr(), addr_of_mut!(fxl[q])) { FHOOKID = -1; } }
                FXFFO = f1; FXCOV = f2; FXATTR = f3; FXPHYS = f4; FXINIT = f5; FX64 = 1;
                if nf == 16 && floc(lnn.as_ptr(), addr_of_mut!(fxnr)) { FXBEST = f6; }   /* partial covers */
            } else { FHOOKID = -1; }
        }
        b"fscratch" => {                           /* c2force scratch picks: force_scratch's locations and globals */
            let mut l1 = [0u8; 32];
            let mut l2 = [0u8; 32];
            let mut v = [0u32; 6];
            let vp = v.as_mut_ptr();
            if sscanf(line, z!("fscratch %d %31s %31s %lx %lx %lx %lx %lx %lx"), addr_of_mut!(FCHOOKID), l1.as_mut_ptr(), l2.as_mut_ptr(),
                      vp.add(0), vp.add(1), vp.add(2), vp.add(3), vp.add(4), vp.add(5)) == 9
                && floc(l1.as_ptr(), addr_of_mut!(fctmp)) && floc(l2.as_ptr(), addr_of_mut!(fcleaf)) {
                FC_REGMAP = v[0]; FC_AVAIL = v[1]; FC_CONF = v[2]; FC_REGSYM = v[3]; FC_NEXT = v[4]; FC_LIST = v[5];
            } else { FCHOOKID = -1; }
        }
        b"fsched" => {                             /* c2force schedule (T32 M4): force_pick's hooks and layout */
            let mut v = [0u32; 6];
            let vp = v.as_mut_ptr();
            if sscanf(line, z!("fsched %d %d %lx %lx %lx %lx %lx %lx"), addr_of_mut!(FQPICKID), addr_of_mut!(FQREGID), vp.add(0), vp.add(1),
                      vp.add(2), vp.add(3), vp.add(4), vp.add(5)) == 8 {
                FQ_READY = v[0]; FQ_ENTRY = v[1]; FQ_EXIT = v[2]; FQ_LEX = v[3] as i32; FQ_UNIT = v[4] as i32; FQ_FL = v[5] as i32;
            } else { FQPICKID = -1; FQREGID = -1; }
        }
        b"fswap" => {                              /* c2force operand swaps (T35 M3a): the sort's return point */
            let mut l1 = [0u8; 32];
            if !(sscanf(line, z!("fswap %d %31s %d %lx"), addr_of_mut!(FWHOOKID), l1.as_mut_ptr(), addr_of_mut!(FWPREID), addr_of_mut!(FWFPCLS)) == 4
                && floc(l1.as_ptr(), addr_of_mut!(fwtup))) { FWHOOKID = -1; }
        }
        b"ffp" => {                                /* c2force x87 stack or memory (T35 M3b) */
            let mut l1 = [0u8; 32];
            let mut l2 = [0u8; 32];
            let mut cb: u32 = 0;
            let nf = sscanf(line, z!("ffp %d %31s %31s %lx"), addr_of_mut!(FFHOOKID), l1.as_mut_ptr(), l2.as_mut_ptr(), &mut cb);
            if !(nf >= 2 && floc(l1.as_ptr(), addr_of_mut!(ffweb))) { FFHOOKID = -1; }
            else if nf == 4 {                       /* 14.00 / 15.00: Color's class 1, the class read at the point */
                if floc(l2.as_ptr(), addr_of_mut!(ffcls)) { FFCOLOR = 1; FFCLSBASE = cb; } else { FFHOOKID = -1; }
            }
        }
        b"fflow" => {                              /* c2force cross-block placement: one point */
            let mut l1 = [0u8; 32];
            let mut l2 = [0u8; 32];
            let mut l3 = [0u8; 32];
            let (mut id, mut pt, mut rn) = (0i32, 0i32, 0i32);
            if sscanf(line, z!("fflow %d %d %d %31s %31s %31s"), &mut id, &mut pt, &mut rn, l1.as_mut_ptr(), l2.as_mut_ptr(), l3.as_mut_ptr()) == 6 {
                for q in 0..nhooks as usize {
                    if hooks[q].id == id {
                        flpoint[q] = pt; flret[q] = rn;
                        if !floc(l1.as_ptr(), addr_of_mut!(flloc[q][0])) { floc(z!("eax"), addr_of_mut!(flloc[q][0])); }
                        if !floc(l2.as_ptr(), addr_of_mut!(flloc[q][1])) { floc(z!("eax"), addr_of_mut!(flloc[q][1])); }
                        if !floc(l3.as_ptr(), addr_of_mut!(flloc[q][2])) { floc(z!("eax"), addr_of_mut!(flloc[q][2])); }
                    }
                }
            }
        }
        b"finl" => {                               /* c2force inline decisions: one point */
            let mut l1 = [0u8; 32];
            let (mut id, mut pt) = (0i32, 0i32);
            let (mut no, mut fo) = (0u32, 0u32);
            let mut v = [0u32; 8];
            let vp = v.as_mut_ptr();
            let nf = sscanf(line, z!("finl %d %d %31s %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx"), &mut id, &mut pt, l1.as_mut_ptr(), &mut no, &mut fo,
                            vp.add(0), vp.add(1), vp.add(2), vp.add(3), vp.add(4), vp.add(5), vp.add(6), vp.add(7));
            if nf == 5 || nf == 13 {
                for q in 0..nhooks as usize {
                    if hooks[q].id == id {
                        inpt[q] = pt;
                        if pt == 2 {
                            if !floc(l1.as_ptr(), addr_of_mut!(incand)) { inpt[q] = 0; }
                            INNODE = no as i32; INFL = fo as i32;
                            if nf == 13 {         /* the SICT layout (cl 17.00) */
                                INLEAF = v[0] as i32; INKIND = v[1] as i32; INSYM = v[2] as i32; INC1 = v[3] as i32;
                                INC2 = v[4] as i32; INC3 = v[5] as i32; INSDEP = v[6] as i32; INSLIM = v[7] as i32;
                            }
                        }
                        if pt == 5 && !floc(l1.as_ptr(), addr_of_mut!(innloc)) { inpt[q] = 0; }
                    }
                }
            }
        }
        b"fgr" => {                                /* c2force riscify: GetReg (13.10) */
            if sscanf(line, z!("fgr %d %lx %lx %lx"), addr_of_mut!(FGHOOKID), addr_of_mut!(FGCUR), addr_of_mut!(FGLIST), addr_of_mut!(FGCNT)) != 4 { FGHOOKID = -1; }
        }
        b"fsp" => {                                /* c2force spill: SpillObvious' look at one web */
            let mut l1 = [0u8; 32];
            if !(sscanf(line, z!("fsp %d %31s"), addr_of_mut!(FBHOOKID), l1.as_mut_ptr()) == 2 && floc(l1.as_ptr(), addr_of_mut!(fbweb))) { FBHOOKID = -1; }
        }
        b"fsched2" => {                            /* c2force schedule, x87 picks (T35 M3c): SchmdBadForFPSch, units */
            let mut v = [0u32; 4];
            let vp = v.as_mut_ptr();
            let mut bz: u32 = 0;
            let mut lu = [0u8; 32];
            let mut l1 = [0u8; 32];
            let mut l2 = [0u8; 32];
            let mut kind: i32 = 0;
            if sscanf(line, z!("fsched2 %lx %d %lx %lx %31s %lx %31s %31s"), vp.add(0), &mut kind, vp.add(1), vp.add(2), lu.as_mut_ptr(), &mut bz,
                      l1.as_mut_ptr(), l2.as_mut_ptr()) == 8 {
                FQ_BAD = v[0]; FQ_BADKIND = kind; FQ_SPEED = v[1]; FQ_LAST = v[2]; FQ_BUSY = bz;
                fqhasunit = floc(lu.as_ptr(), addr_of_mut!(fqunit)) as i32;
                fqnbusy = 0;
                if floc(l1.as_ptr(), addr_of_mut!(fqbusy[0])) { fqnbusy = 1; }
                if fqnbusy != 0 && !eq(l2.as_ptr(), z!("-")) && floc(l2.as_ptr(), addr_of_mut!(fqbusy[1])) { fqnbusy = 2; }
            }
        }
        b"fslot" => {                              /* c2force slots (T32 M2): force_slot's globals */
            let mut v = [0u32; 14];
            let vp = v.as_mut_ptr();
            if sscanf(line, z!("fslot %d %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx"), addr_of_mut!(FSHOOKID), vp.add(0), vp.add(1), vp.add(2),
                      vp.add(3), vp.add(4), vp.add(5), vp.add(6), vp.add(7), vp.add(8), vp.add(9), vp.add(10), vp.add(11), vp.add(12)) == 14 {
                FS_NEL = v[0]; FS_N2S = v[1]; FS_LOD = v[2]; FS_COL = v[3]; FS_NCOL = v[4]; FS_FUNC = v[5];
                FS_CAP = v[6] as i32; FS_FLAGS = v[7] as i32; FS_ALLOCA = v[8] as i32; FS_NOHOME = v[9] as i32;
                FS_COOKIE = v[10] as i32; FS_GSCOPY = v[11] as i32; FS_OVL = v[12];
            } else { FSHOOKID = -1; }
        }
        b"fcolour" => {                            /* c2force colour order / width: the hook, the parameter count */
            let mut v: u32 = 0;
            let mut l1 = [0u8; 32];
            if sscanf(line, z!("fcolour %d %lx %31s"), addr_of_mut!(FKHOOKID), &mut v, l1.as_mut_ptr()) == 3 && floc(l1.as_ptr(), addr_of_mut!(fkstep)) { FK_NPAR = v; }
            else { FKHOOKID = -1; }
        }
        b"fcelem" => {                             /* c2force colour membership: colorElemental's element, return, npar */
            let mut l1 = [0u8; 32];
            let mut l2 = [0u8; 32];
            let mut l3 = [0u8; 32];
            let ok = sscanf(line, z!("fcelem %d %31s %31s %31s"), addr_of_mut!(FEHOOKID), l1.as_mut_ptr(), l2.as_mut_ptr(), l3.as_mut_ptr()) == 4
                && floc(l1.as_ptr(), addr_of_mut!(fesym)) && floc(l2.as_ptr(), addr_of_mut!(feret))
                && (if l3[0] == b'g' { fenparg = strtoul(l3.as_ptr().add(1), null_mut(), 16); fenparg != 0 } else { floc(l3.as_ptr(), addr_of_mut!(fenpar)) });
            if !ok { FEHOOKID = -1; }
        }
        b"fcolour64" => {                          /* c2force colour order / width on x64: the hook, StackPack's loc */
            let mut l1 = [0u8; 32];
            if sscanf(line, z!("fcolour64 %d %31s"), addr_of_mut!(FKHOOKID), l1.as_mut_ptr()) == 2 && floc(l1.as_ptr(), addr_of_mut!(fk64this)) { FK64 = 1; }
            else { FKHOOKID = -1; }
        }
        b"fslot64" => {                            /* c2force slots on x64 (17.00 StackPack): force_slot64's layout */
            let mut l1 = [0u8; 32];
            let mut v = [0u32; 25];
            let vp = v.as_mut_ptr();
            if sscanf(line, z!("fslot64 %d %31s %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx %lx"),
                      addr_of_mut!(FSHOOKID), l1.as_mut_ptr(), vp, vp.add(1), vp.add(2), vp.add(3), vp.add(4), vp.add(5), vp.add(6), vp.add(7),
                      vp.add(8), vp.add(9), vp.add(10), vp.add(11), vp.add(12), vp.add(13), vp.add(14), vp.add(15), vp.add(16), vp.add(17),
                      vp.add(18), vp.add(19), vp.add(20), vp.add(21), vp.add(22), vp.add(23)) == 26 && floc(l1.as_ptr(), addr_of_mut!(fs64this)) {
                FS_TFUNC = v[0]; FS_TOVL = v[1]; FS_TNOHOME = v[2]; FS_TMOD = v[3]; FS_MODGS = v[4] as i32;
                FS_CAP = v[5] as i32; FS_COOKIE = v[6] as i32; FS_FLAGS = v[7] as i32; FS_GSCOPY = v[8] as i32;
                FS_SHADOW = v[9] as i32; FS_ONEL = v[10] as i32; FS_OLOD = v[11] as i32; FS_OCOL = v[12] as i32;
                FS_ONCOL = v[13] as i32; FS_ONPAR = v[14] as i32; FS_ON2S = v[15] as i32; FS_SSR = v[16] as i32;
                FS_KIND = v[17] as i32; FS_TNUM = v[18] as i32; FS_TOFF = v[19] as i32; FS_SIZE = v[20] as i32;
                FS_ACODE = v[21] as i32; FS_FL6 = v[22] as i32; FS_NNEXT = v[23] as i32; FS64 = 1;
            } else { FSHOOKID = -1; }
        }
        _ => return false,
    }
    true
}

/* install()'s c2force points: each hook id to its hook index, `# c2force ...point` lines, the directive file */
unsafe fn install_points() {
    let nh = nhooks as usize;
    if FHOOKID >= 0 {                              /* c2force: the decision hook, then the directives */
        for i in 0..nh { if hooks[i].id == FHOOKID { FHOOK = i as i32; } }
        out!("# c2force point %d\n", FHOOK);
        if FHOOK >= 0 { fload(); }
    }
    if FCHOOKID >= 0 {                             /* c2force scratch picks */
        for i in 0..nh { if hooks[i].id == FCHOOKID { FCHOOK = i as i32; } }
        out!("# c2force scratchpoint %d\n", FCHOOK);
    }
    if FQPICKID >= 0 {                             /* c2force schedule (T32 M4) */
        for i in 0..nh { if hooks[i].id == FQPICKID { FQPICK = i as i32; } if hooks[i].id == FQREGID { FQREG = i as i32; } }
        out!("# c2force schedpoint %d %d\n", FQPICK, FQREG);
        if FQPICK >= 0 && FQREG >= 0 && FHOOK < 0 && FSHOOK < 0 { fload(); }
    }
    if FSHOOKID >= 0 {                             /* c2force slots (T32 M2) */
        for i in 0..nh { if hooks[i].id == FSHOOKID { FSHOOK = i as i32; } }
        out!("# c2force slotpoint %d\n", FSHOOK);
        if FSHOOK >= 0 && FHOOK < 0 && !(FQPICK >= 0 && FQREG >= 0) { fload(); }
    }
    if FFHOOKID >= 0 {                             /* c2force x87 stack or memory (T35 M3b) */
        for i in 0..nh { if hooks[i].id == FFHOOKID { FFHOOK = i as i32; } }
        out!("# c2force fppoint %d\n", FFHOOK);
    }
    if FGHOOKID >= 0 {                             /* c2force riscify */
        for i in 0..nh { if hooks[i].id == FGHOOKID { FGHOOK = i as i32; } }
        out!("# c2force riscifypoint %d\n", FGHOOK);
    }
    if FBHOOKID >= 0 {                             /* c2force spill */
        for i in 0..nh { if hooks[i].id == FBHOOKID { FBHOOK = i as i32; } }
        out!("# c2force spillpoint %d\n", FBHOOK);
    }
    {                                              /* c2force inline decisions: all four points or none */
        let mut pts = 0i32;
        for i in 0..nh { if inpt[i] != 0 { pts |= 1i32.wrapping_shl(inpt[i] as u32); } }
        if pts != 0 && (pts & 0x1e) != 0x1e { for i in 0..nh { inpt[i] = 0; } }
        inprobe = ((pts & 0x3e) == 0x3e) as i32;   /* point 5: SICT's own node (cl 17.00) */
        if pts != 0 { out!("# c2force inlinepoint %d\n", if (pts & 0x1e) == 0x1e { 4 } else { -1 }); }
    }
    if FWHOOKID >= 0 {                             /* c2force operand swaps (T35 M3a) */
        for i in 0..nh { if hooks[i].id == FWHOOKID { FWHOOK = i as i32; } if hooks[i].id == FWPREID { FWPRE = i as i32; } }
        if FWPREID >= 0 && FWPRE < 0 { FWHOOK = -1; }
        out!("# c2force swappoint %d\n", FWHOOK);
    }
    if FKHOOKID >= 0 {                             /* c2force colour order / width (needs the fslot globals) */
        for i in 0..nh { if hooks[i].id == FKHOOKID { FKHOOK = i as i32; } }
        if FSHOOK < 0 { FKHOOK = -1; }
        out!("# c2force colourpoint %d\n", FKHOOK);
    }
    if FEHOOKID >= 0 {                             /* c2force colour membership (needs the fslot globals) */
        for i in 0..nh { if hooks[i].id == FEHOOKID { FEHOOK = i as i32; } }
        if FSHOOK < 0 { FEHOOK = -1; }
        out!("# c2force elempoint %d\n", FEHOOK);
    }
}
