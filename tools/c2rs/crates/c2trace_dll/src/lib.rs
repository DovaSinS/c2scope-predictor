//! c2trace.dll in Rust: a function-by-function port of the C in tools/c2trace.py (DLL_SRC). Read the C's header
//! comment for the config directives, the spec grammar and the log lines; names here are the C's (`fn_` for `fn`).
//! Same behaviour and the same log bytes: the CRT does the formatting and parsing (_snprintf, sscanf, strtol, fgets
//! via FFI, linked in statically as the C DLL's /MT), so every log line is MSVC printf output. The C's quirks are
//! kept (marked `C:`). readd's __try/__except is a probe instruction plus a vectored handler (probe_veh).
//! The c2force half (the C after dumpg) is in force.rs, spliced in with include! so both share the globals as in C.
#![allow(suspicious_runtime_symbol_definitions, static_mut_refs, non_upper_case_globals, non_snake_case, non_camel_case_types, unused_unsafe,
         unused_assignments, unused_mut, dead_code, clippy::all)]

use core::arch::{asm, global_asm};
use core::ffi::c_void;
use core::ptr::{addr_of_mut, null, null_mut};

type DWORD = u32;
type BYTE = u8;
type HANDLE = *mut c_void;
type FILE = c_void;
const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentThreadId() -> u32;
    fn InitializeCriticalSection(cs: *mut c_void);
    fn EnterCriticalSection(cs: *mut c_void);
    fn LeaveCriticalSection(cs: *mut c_void);
    fn WriteFile(h: HANDLE, b: *const u8, n: u32, w: *mut u32, o: *mut c_void) -> i32;
    fn CloseHandle(h: HANDLE) -> i32;
    fn CreateFileA(p: *const u8, acc: u32, share: u32, sa: *mut c_void, disp: u32, fl: u32, t: HANDLE) -> HANDLE;
    fn TerminateProcess(h: HANDLE, c: u32) -> i32;
    fn GetCurrentProcess() -> HANDLE;
    fn GetEnvironmentVariableA(n: *const u8, b: *mut u8, s: u32) -> u32;
    fn GetProcessHeap() -> HANDLE;
    fn HeapAlloc(h: HANDLE, f: u32, n: usize) -> *mut c_void;
    fn VirtualAlloc(a: *mut c_void, n: usize, t: u32, p: u32) -> *mut c_void;
    fn VirtualProtect(a: *mut c_void, n: usize, p: u32, old: *mut u32) -> i32;
    fn FlushInstructionCache(h: HANDLE, a: *const c_void, n: usize) -> i32;
    fn GetModuleHandleA(n: *const u8) -> HANDLE;
    fn AddVectoredExceptionHandler(first: u32, h: unsafe extern "system" fn(*mut *mut u32) -> i32) -> *mut c_void;
    fn DisableThreadLibraryCalls(h: HANDLE) -> i32;
}
#[link(name = "legacy_stdio_definitions")]
extern "C" {
    fn _snprintf(b: *mut u8, n: usize, f: *const u8, ...) -> i32;
    fn sprintf(b: *mut u8, f: *const u8, ...) -> i32;
    fn sscanf(s: *const u8, f: *const u8, ...) -> i32;
}
extern "C" {
    fn strtol(s: *const u8, e: *mut *mut u8, b: i32) -> i32;
    fn strtoul(s: *const u8, e: *mut *mut u8, b: i32) -> u32;
    fn atoi(s: *const u8) -> i32;
    fn strcmp(a: *const u8, b: *const u8) -> i32;
    fn strncmp(a: *const u8, b: *const u8, n: usize) -> i32;
    fn strstr(a: *const u8, b: *const u8) -> *mut u8;
    fn strchr(a: *const u8, c: i32) -> *mut u8;
    fn strrchr(a: *const u8, c: i32) -> *mut u8;
    fn strcpy(d: *mut u8, s: *const u8) -> *mut u8;
    fn strncpy(d: *mut u8, s: *const u8, n: usize) -> *mut u8;
    fn strlen(s: *const u8) -> usize;
    fn strspn(s: *const u8, c: *const u8) -> usize;
    fn strcspn(s: *const u8, c: *const u8) -> usize;
    fn strtok(s: *mut u8, d: *const u8) -> *mut u8;
    fn fopen(p: *const u8, m: *const u8) -> *mut FILE;
    fn fgets(b: *mut u8, n: i32, f: *mut FILE) -> *mut u8;
    fn fgetc(f: *mut FILE) -> i32;
    fn feof(f: *mut FILE) -> i32;
    fn fclose(f: *mut FILE) -> i32;
}

/// A NUL-terminated literal as `*const u8`.
macro_rules! z { ($s:expr) => { concat!($s, "\0").as_ptr() }; }
/// out(fmt, ...) with a format pointer (the C's conditional formats).
macro_rules! outp { ($f:expr $(, $a:expr)* $(,)?) => {{
    if BLEN > BUFSZ - 40000 { flush(); }      /* room for a long line (a 256-element corder) */
    let n = _snprintf(addr_of_mut!(BUF).cast::<u8>().add(BLEN as usize), (BUFSZ - BLEN - 1) as usize, $f $(, $a)*);
    if n > 0 { BLEN += n; }
}}; }
macro_rules! out { ($f:literal $(, $a:expr)* $(,)?) => { outp!(z!($f) $(, $a)*) }; }
macro_rules! snp { ($b:expr, $n:expr, $f:literal $(, $a:expr)* $(,)?) => { _snprintf($b, ($n) as usize, z!($f) $(, $a)*) }; }
macro_rules! snpp { ($b:expr, $n:expr, $f:expr $(, $a:expr)* $(,)?) => { _snprintf($b, ($n) as usize, $f $(, $a)*) }; }
/// C's `n++ < max` in a loop condition.
macro_rules! pinc { ($k:expr, $max:expr) => {{ let o = $k; $k += 1; o < $max }}; }
/// C's `k++` as a value.
macro_rules! pp { ($k:expr) => {{ let o = $k; $k += 1; o }}; }

unsafe fn eq(a: *const u8, b: *const u8) -> bool { strcmp(a, b) == 0 }
/// A directive's FUNC against c2's name: `f` also matches `_f` (the C's repeated strcmp pair, flmine, inname).
unsafe fn fmine(want: *const u8, nm: *const u8) -> bool { eq(want, nm) || (*nm == b'_' && eq(want, nm.add(1))) }
unsafe fn ld(p: *mut u32) -> u32 { p.read_unaligned() }
unsafe fn st(p: *mut u32, v: u32) { p.write_unaligned(v) }
unsafe fn wr(a: u32, v: u32) { (a as *mut u32).write_unaligned(v) }

const MAXHOOK: usize = 128;
const MAXSPEC: usize = 96;            /* specs per hook (was 12; c2ncol --export logs 73 at one probe) */
const MAXDEPTH: usize = 4096;
const NSAVE: usize = 8;

#[repr(C)]
struct Regs { edi: u32, esi: u32, ebp: u32, esp: u32, ebx: u32, edx: u32, ecx: u32, eax: u32, eflags: u32, slot: u32 } /* pushfd;pushad image */
unsafe fn regp(r: *mut Regs, i: i32) -> *mut u32 { (r as *mut u32).add(i as usize) }

const MAXDER: usize = 12;             /* '>' / '~' steps per spec (was 6: longer PREF-chain specs were cut short) */
#[repr(C)]
#[derive(Clone, Copy)]
struct Spec { base: i32, idx: u32, nder: i32, der: [i32; MAXDER], tbl: [u8; MAXDER], n: i32, w1: i32, w2: i32, nx: i32 } /* base: 0..7 reg, 8 s, 9 a, 10 g, 11 t */
static mut delta: DWORD = 0;            /* actual c2 base - imgbase */
static mut TLSIDX: DWORD = 0;           /* `set tlsidx <VA>`: c2.dll's __tls_index (cl 17.00); base 't' and `set curfunctls` */
fn tlsarray() -> DWORD {               /* the TEB's ThreadLocalStoragePointer (fs:[0x2c]) */
    let a: u32;
    unsafe { asm!("mov {0}, dword ptr fs:[0x2c]", out(reg) a, options(nostack, readonly, preserves_flags)); }
    a
}
unsafe fn tlsblock() -> DWORD {        /* c2.dll's TLS block of the calling thread, 0 if unknown */
    let (mut idx, mut b) = (0u32, 0u32);
    if TLSIDX == 0 || !readd(TLSIDX + delta, &mut idx) || !readd(tlsarray() + 4 * idx, &mut b) { return 0; }
    b
}
static mut imgbase: DWORD = 0x10b00000;
static mut REGNAME: DWORD = 0x10cec7b8;
static mut OPNAME: DWORD = 0x10ceb3d8;   /* 14.00.50727.762; `set` changes them */
static mut OPCOUNT: DWORD = 0xffffffff;  /* entries in the opcode-name table (13.10: machine opcodes only) */
static mut LBLK: i32 = 0x20;
static mut LLEN: i32 = 0x1c;
static mut LMEM: i32 = 0x24;
static mut opx: [[u8; 20]; 1024] = [[0; 20]; 1024];
#[repr(C)]
struct Hook {
    id: i32, rva: DWORD, steal: i32, exitp: i32, ne: i32, nx: i32,
    ni: i32, ilen: [i32; 8], kind: [i32; 8], cc: [i32; 8], tgt: [DWORD; 8],   /* displaced instrs: kind 0 copy, 1 jcc, 2 jmp, 3 call */
    e: [Spec; MAXSPEC], x: [Spec; MAXSPEC],
}
#[repr(C)]
struct Frame { hook: i32, esp: DWORD, ret: DWORD, save: [DWORD; NSAVE], tid: DWORD, d: i32 }

static mut hooks: [Hook; MAXHOOK] = unsafe { core::mem::zeroed() };
static mut nhooks: i32 = 0;
/* Threads: frames from one pool, each tagged with its thread and that thread's depth; both handlers run under one
 * lock; "# thread N" precedes an event of another thread than the previous event's (see the C). */
static mut frames: [Frame; MAXDEPTH] = unsafe { core::mem::zeroed() };      /* tid 0 = free */
const MAXTHR: usize = 64;
static mut tids: [DWORD; MAXTHR] = [0; MAXTHR];
static mut tdep: [i32; MAXTHR] = [0; MAXTHR];
static mut ntids: i32 = 0;
static mut lastthr: i32 = -1;
static mut lk: [u32; 6] = [0; 6];       /* CRITICAL_SECTION (24 bytes on x86) */
static mut lkinit: i32 = 0;
const FNMAX: usize = 1024;
const VNMAX: usize = 256;
fn fpicks(nth: i32, seen: i32, pass: i32) -> bool { if pass != 0 { nth == 0 } else { nth == seen } }  /* FPICKS */
unsafe fn thr() -> i32 {               /* this thread's ordinal; logs the change of thread */
    let t = GetCurrentThreadId();
    let mut i = 0;
    while i < ntids && tids[i as usize] != t { i += 1; }
    if i == ntids && ntids < MAXTHR as i32 { tids[ntids as usize] = t; ntids += 1; }
    if i >= MAXTHR as i32 { i = MAXTHR as i32 - 1; }   /* C: the 65th thread on shares ordinal 63 */
    i
}
unsafe fn thrmark(i: i32) { if i != lastthr && (lastthr >= 0 || i != 0) { out!("# thread %d\n", i); } lastthr = i; }
static mut seq: u32 = 0;
static mut maxev: u32 = 0xffffffff;
static mut logf: HANDLE = INVALID_HANDLE_VALUE;
const BUFSZ: i32 = 1 << 17;
static mut BUF: [u8; 1 << 17] = [0; 1 << 17];
static mut BLEN: i32 = 0;
static mut eachflush: i32 = 0;
static mut exits: *mut u8 = null_mut();  /* per-depth exit stubs */

/* The log's size cap (C2TRACE_MAXLOG_MB, default 4096): past it `# log cap reached` and exit status 0xc2. */
static mut logtotal: u64 = 0;
static mut logcap: u64 = 0;
unsafe fn flush() {
    let mut w = 0u32;
    if BLEN != 0 && logf != INVALID_HANDLE_VALUE {
        WriteFile(logf, BUF.as_ptr(), BLEN as u32, &mut w, null_mut());
        logtotal += BLEN as u32 as u64;
        if logcap != 0 && logtotal > logcap {
            let mut m = [0u8; 160];
            let k = snp!(m.as_mut_ptr(), 160, "\n# log cap reached: %lu MB (C2TRACE_MAXLOG_MB); the compile is stopped\n",
                         (logtotal >> 20) as u32);
            if k > 0 { WriteFile(logf, m.as_ptr(), k as u32, &mut w, null_mut()); }
            CloseHandle(logf);
            TerminateProcess(GetCurrentProcess(), 0xc2);
        }
    }
    BLEN = 0;
}

/* readd: the C's `__try { *v = *(DWORD *)a; } __except (1)`. c2t_probe's one load either completes or faults; a fault
 * at c2t_probe_at is resumed at c2t_probe_fail by probe_veh (registered ahead of fault_log), which returns 0 and
 * leaves *v as it was. The first 64 KB are never mapped: no fault taken for them (see the C). */
global_asm!(
    ".globl _c2t_probe",
    "_c2t_probe:",
    "mov ecx, dword ptr [esp+4]",
    "mov edx, dword ptr [esp+8]",
    ".globl _c2t_probe_at",
    "_c2t_probe_at:",
    "mov eax, dword ptr [ecx]",
    "mov dword ptr [edx], eax",
    "mov eax, 1",
    "ret",
    ".globl _c2t_probe_fail",
    "_c2t_probe_fail:",
    "xor eax, eax",
    "ret",
);
extern "C" {
    fn c2t_probe(a: u32, v: *mut u32) -> i32;
    fn c2t_probe_at();
    fn c2t_probe_fail();
}
unsafe extern "system" fn probe_veh(ep: *mut *mut u32) -> i32 {
    let ctx = *ep.add(1);
    let eip = ctx.add(0xb8 / 4);              /* CONTEXT.Eip (x86) */
    if *eip == c2t_probe_at as *const () as usize as u32 { *eip = c2t_probe_fail as *const () as usize as u32; return -1; }  /* CONTINUE_EXECUTION */
    0
}
unsafe fn readd(a: DWORD, v: *mut DWORD) -> bool {
    if a < 0x10000 { return false; }
    c2t_probe(a, v) != 0
}

static regn: [&[u8; 4]; 8] = [b"edi\0", b"esi\0", b"ebp\0", b"esp\0", b"ebx\0", b"edx\0", b"ecx\0", b"eax\0"];

static mut pend_il: DWORD = 0;
static mut pend_max: i32 = 0;
static mut ilmax: i32 = 2000000;
static mut pend_x: i32 = 0;            /* '%+' / '!+': extended dump (dumpilx) */
static mut pend_fp: DWORD = 0;         /* '&': x87 view (dumpfp, 13.10 FPColor) */
static mut pend_g: DWORD = 0;          /* '^': globreg view (dumpg) */
unsafe fn emit(s: *const Spec, ns: i32, r: *mut Regs, stk: *mut u32, f: *mut Frame) {
    for i in 0..ns.max(0) as usize {
        let s = &*s.add(i);
        let mut v: DWORD = 0;
        let mut ok = true;
        if s.base < 8 { v = *regp(r, s.base); }
        else if s.base == 8 { ok = if !stk.is_null() { readd(stk as u32 + 4 * s.idx, &mut v) } else { false }; }
        else if s.base == 10 { v = s.idx + delta; }
        else if s.base == 11 { v = tlsblock(); ok = if v != 0 { v += s.idx; true } else { false }; }
        else { ok = if !f.is_null() && s.idx < NSAVE as u32 { v = (*f).save[s.idx as usize]; true } else { false }; }
        let mut j = 0usize;
        while ok && j < s.nder as usize {
            ok = if s.tbl[j] != 0 { readd(s.der[j] as u32 + delta + 4 * v, &mut v) } else { readd(v + s.der[j] as u32, &mut v) };
            j += 1;
        }
        if !ok { out!(" ?"); continue; }
        if s.n <= -2 && s.n >= -5 {
            out!(" IL"); pend_il = v; pend_x = (s.n < -3) as i32; pend_max = if s.n & 1 != 0 { 1 } else { ilmax }; continue;
        }
        if s.n == -6 { out!(" FP"); pend_fp = v; continue; }
        if s.n == -7 { out!(" GV"); pend_g = v; continue; }
        if s.n <= -100 {      /* '*N': a list from v (next at +0): words +8 and +0xc of up to N nodes */
            let (mut a, mut b, mut c) = (v, 0u32, 0u32);
            let mut m = 0;
            out!(" [");
            while a != 0 && m < -s.n - 100 && readd(a + s.w1 as u32, &mut b) && (s.w2 < 0 || readd(a + s.w2 as u32, &mut c)) {
                if s.w2 < 0 { outp!(if m != 0 { z!(" %x") } else { z!("%x") }, b); }
                else { outp!(if m != 0 { z!(" %x %x") } else { z!("%x %x") }, b, c); }
                m += 1;
                if !readd(a + s.nx as u32, &mut a) { break; }
            }
            out!("]");
            continue;
        }
        if s.n < 0 {           /* '$': C string at v */
            let mut c = [0u8; FNMAX];
            let mut m = 0usize;
            let mut w: DWORD = 0;
            while m < FNMAX - 1 && readd(v + m as u32, &mut w) && { c[m] = w as u8; c[m] != 0 } {
                let ch = c[m] as i8;
                if ch <= b' ' as i8 || ch > b'~' as i8 || b"[]|\"".contains(&c[m]) { c[m] = b'.'; }
                m += 1;
            }
            c[m] = 0;
            out!(" \"%s\"", c.as_ptr());
        } else if s.n != 0 {
            out!(" [");
            for k in 0..s.n {
                let mut w = 0u32;
                if readd(v + 4 * k as u32, &mut w) { outp!(if k != 0 { z!(" %x") } else { z!("%x") }, w); }
                else { outp!(if k != 0 { z!(" ?") } else { z!("?") }); }
            }
            out!("]");
        } else { out!(" %x", v); }
    }
}

unsafe fn rstr(a: DWORD, c: *mut u8, max: i32) -> i32 {
    let mut m = 0i32;
    let mut w: DWORD = 0;
    while m < max - 1 && readd(a + m as u32, &mut w) && { *c.add(m as usize) = w as u8; w as u8 != 0 } {
        let ch = w as u8 as i8;
        if ch <= b' ' as i8 || ch > b'~' as i8 { *c.add(m as usize) = b'.'; }
        m += 1;
    }
    *c.add(m as usize) = 0;
    m
}
unsafe fn rb(a: DWORD) -> BYTE { let mut w = 0; readd(a, &mut w); w as BYTE }
unsafe fn rd(a: DWORD) -> DWORD { let mut w = 0; readd(a, &mut w); w }
/* `func <text>` (repeatable) + `set curfunc <VA>`: log only while the function being compiled is named so. */
const MAXFF: usize = 4;
static mut ffilt: [[u8; FNMAX]; MAXFF] = [[0; FNMAX]; MAXFF];
static mut nffilt: i32 = 0;
static mut CURFUNC: DWORD = 0x10d123ac;
static mut CURFUNCTLS: DWORD = 0;       /* `set curfunctls <off>`: _CurFunc is at this offset of the TLS block (cl 17.00) */
static mut CFNAME: i32 = 4;             /* `set cfname <off>`: the name pointer's offset in [FUNC+0] (13.00.9044: 0x18) */
fn idch(c: u8) -> bool { c.is_ascii_alphanumeric() || c == b'_' || c == b'$' }
/* A filter is a substring of the decorated name; one written `=pat` matches only as whole name parts. */
unsafe fn namehas(nm: *const u8, pat: *const u8) -> bool {
    let mut p = nm;
    if *pat != b'=' { return !strstr(nm, pat).is_null(); }
    let pat = pat.add(1);
    let n = strlen(pat);
    if n == 0 { return true; }
    loop {
        p = strstr(p, pat);
        if p.is_null() { break; }
        let okb = !idch(*pat) || p == nm || !idch(*p.sub(1)) || (p.sub(1) == nm && *p.sub(1) == b'_');
        let oka = !idch(*pat.add(n - 1)) || !idch(*p.add(n));
        if okb && oka { return true; }
        p = p.add(1);
    }
    false
}
unsafe fn curfuncp() -> DWORD { if CURFUNCTLS != 0 { tlsblock() + CURFUNCTLS } else { CURFUNC + delta } }
unsafe fn infunc() -> bool {
    let mut nm = [0u8; 1024];
    let (mut f, mut s, mut n) = (0u32, 0u32, 0u32);
    let mut m = 0usize;
    if nffilt == 0 { return true; }
    if !readd(curfuncp(), &mut f) || f == 0 || !readd(f, &mut s) || s == 0 || !readd(s + CFNAME as u32, &mut n) || n == 0 { return false; }
    while m < nm.len() - 1 && readd(n + m as u32, &mut f) && { nm[m] = f as u8; nm[m] != 0 } { m += 1; }
    nm[m] = 0;
    for i in 0..nffilt as usize { if !namehas(nm.as_ptr(), ffilt[i].as_ptr()) { return false; } }
    true
}
/* IL layout (`set`; defaults = 14.00). */
static mut LNEXT: i32 = 0;
static mut LOP: i32 = 4;
static mut LKIND: i32 = 8;
static mut LFLG: i32 = 9;
static mut LLINE: i32 = 0x14;
static mut LSRC: i32 = 0x28;
static mut LDST: i32 = 0x2c;
static mut LTYW: i32 = 0x0a;
static mut LPAY: i32 = 0x18;
static mut LPAY2: i32 = 0x1c;
static mut SNAME: i32 = 0;
static mut SKIND: i32 = 4;
static mut SNUM: i32 = 0x1c;
static mut ILRAW: i32 = 0;
static mut LICON: i32 = -1;
static mut SNSTR: i32 = 4;
static mut LMD: i32 = -1;
static mut LMB: i32 = -1;
static mut LMI: i32 = -1;
static mut LMS: i32 = 0x14;
static mut ILNUM: i32 = 0;              /* `set ilnum <off>`: "T N <tuple> <word at +off>" after each T I line */
static mut kmap: [BYTE; 256] = [0; 256];
static mut kmapset: i32 = 0;
unsafe fn kindof(t: DWORD) -> BYTE { let k = rb(t + LKIND as u32); if kmapset != 0 { kmap[k as usize] } else { k } }
unsafe fn rawwords(a: DWORD) {
    if ILRAW == 0 { return; }
    out!("T R %x", a);
    for i in 0..ILRAW { out!(" %x", rd(a + 4 * i as u32)); }
    out!("\n");
}
unsafe fn symname(mut x: DWORD) {
    let mut c = [0u8; 64];
    if x == 0 { out!("0"); return; }
    let mut k = rb(x + SKIND as u32);
    if k == 1 { rstr(rd(REGNAME + delta + 4 * rd(x + SNUM as u32)), c.as_mut_ptr(), 64); out!("%s", c.as_ptr()); return; }
    if k == 2 { out!("^"); x = rd(x + SNAME as u32); if x == 0 { out!("?"); return; } k = rb(x + SKIND as u32); }
    if rd(x + SNAME as u32) != 0 && rstr(rd(rd(x + SNAME as u32) + SNSTR as u32), c.as_mut_ptr(), 64) != 0 { out!("%s", c.as_ptr()); }
    else { out!("%c%d", (if k == 3 { b't' } else if k == 0xd { b'k' } else { b's' }) as i32, rd(x + SNUM as u32)); }
}
static mut LEXT: i32 = 0x30;
static mut LLABT: i32 = 0x33;
static mut LBRCC: i32 = 0x0a;
static mut LFC: i32 = 0x18;
static mut FCDBG: i32 = 0;              /* extended dump layout, below */
static mut FENAME: i32 = 0;             /* `set fename 1` (13.10): CODEADDR leaves print the front-end symbol's name at sym+4 */
static mut ILPAS: i32 = 0;              /* `set ilpas <off>`: memory leaves also print "@<word at leaf+off>" */
unsafe fn cdname(s: DWORD) -> bool {    /* a call / tail-jump target: its symbol is the front end's, name pointer at +4 */
    let mut c = [0u8; 80];
    if s == 0 { return false; }
    let t = rd(s + LLABT as u32);
    if t != 0 && kindof(t) == 27 { return false; }   /* a label (branch target): keep the old text */
    let p = rd(s + 4);
    if p == 0 || rstr(p, c.as_mut_ptr(), 80) == 0 || !(c[0] == b'_' || c[0] == b'?' || c[0] == b'@' || c[0].is_ascii_alphabetic()) { return false; }
    out!("%s", c.as_ptr());
    true
}
unsafe fn leaf(l: DWORD) {
    let k = kindof(l);
    match k {
        1 => {
            let a = rd(l + LPAY as u32);
            let b = rd(l + LPAY2 as u32);
            if b != 0 && b != a && rb(b + SKIND as u32) == 1 { symname(b); out!("="); }
            symname(a);
        }
        4 => { if !(FENAME != 0 && cdname(rd(l + LPAY as u32))) { symname(rd(l + LPAY as u32)); } }  /* else fall through */
        2 | 3 => symname(rd(l + LPAY as u32)),
        7 => out!("%d", rd(l + (if LICON < 0 { LPAY } else { LICON }) as u32)),
        9 => out!("fconst"),
        5 | 6 => {
            out!("[");
            if rd(l + LMEM as u32) != 0 { symname(rd(l + LMEM as u32)); out!("+"); }
            let mb = (if LMB < 0 { LMEM + 8 } else { LMB }) as u32;
            if rd(l + mb) != 0 { leaf(rd(l + mb)); out!("+"); }
            let mi = (if LMI < 0 { LMEM + 12 } else { LMI }) as u32;
            if rd(l + mi) != 0 { leaf(rd(l + mi)); out!("*%d+", 1i32 << (rb(l + LMS as u32) & 15)); }
            out!("%d]", rd(l + (if LMD < 0 { LMEM + 4 } else { LMD }) as u32) as i32);
            if ILPAS != 0 { out!("@%x", rd(l + ILPAS as u32)); }
        }
        11 => out!("regset"),
        12 => out!("pas%d", rd(l + LPAY as u32)),
        _ => out!("k%d", rb(l + LKIND as u32) as i32),
    }
    out!(":%x", rd(l + LTYW as u32) & 0xffff);
}
unsafe fn oplist(mut l: DWORD) {
    let mut n = 0;
    while l != 0 && pinc!(n, 16) { out!(" "); leaf(l); l = rd(l + LNEXT as u32); }
}
static mut ILSYMW: i32 = 0;             /* `set ilsymw N`: with ilraw, "T S <sym> <N words>" after each leaf's T R line */
unsafe fn rawlist(mut l: DWORD) {
    let mut n = 0;
    while ILRAW != 0 && l != 0 && pinc!(n, 16) {
        rawwords(l);
        if ILSYMW != 0 {
            let s = rd(l + LPAY as u32);
            out!("T S %x", s);
            let mut i = 0;
            while s != 0 && i < ILSYMW { out!(" %x", rd(s + 4 * i as u32)); i += 1; }
            out!("\n");
        }
        l = rd(l + LNEXT as u32);
    }
}
unsafe fn opname_of(op: DWORD, c: *mut u8, max: i32) {   /* dumpil's and xopname's opcode name (the same code) */
    if op >= OPCOUNT && op - OPCOUNT < 1024 && opx[(op - OPCOUNT) as usize][0] != 0 { strcpy(c, opx[(op - OPCOUNT) as usize].as_ptr()); }
    else if op >= OPCOUNT || rstr(rd(OPNAME + delta + 4 * op), c, max) == 0 { sprintf(c, z!("op%x"), op); }
}
unsafe fn dumpil(mut t: DWORD, max: i32) {
    let mut n = 0;
    let mut c = [0u8; 48];
    while t != 0 && pinc!(n, max) {
        let k = kindof(t);
        let f = rb(t + LFLG as u32);
        let op = rd(t + LOP as u32);
        if k == 26 { out!("T B %x\n", rd(t + LBLK as u32)); }
        else if k == 27 { out!("T L %x\n", t); }
        else if f & 1 != 0 {
            opname_of(op, c.as_mut_ptr(), 48);
            out!("T I %x %s %d %d |", t, c.as_ptr(), rd(t + LLINE as u32) & 0xffff, rb(t + LLEN as u32) as i32);
            oplist(rd(t + LDST as u32)); out!(" <-"); oplist(rd(t + LSRC as u32));
            if k == 18 && kindof(rd(t + LSRC as u32)) == 4 { out!(" ->"); }
            out!("\n");
            if ILNUM != 0 { out!("T N %x %x\n", t, rd(t + ILNUM as u32)); }
        } else if ILRAW != 0 { out!("T K %x kind %d op %x\n", t, rb(t + LKIND as u32) as i32, op); }
        if ILRAW != 0 { rawwords(t); if f & 1 != 0 { rawlist(rd(t + LDST as u32)); rawlist(rd(t + LSRC as u32)); } }
        if BLEN > BUFSZ - 1024 { flush(); }
        t = rd(t + LNEXT as u32);
    }
}

/* ---- extended IL dump ('%+' / '!+' specs): see the C's comment. */
static mut LEXTI: i32 = -1;             /* `set extin`: INTRINSIC's number when it is not at `ext` (cl 17.00 x64: 0x48) */
static mut LLABS: i32 = 0x24;
static mut LCASE: i32 = 0x0c;
static mut LCASEN: i32 = 0;
static mut FC64: i32 = 0;
static mut OPEH: DWORD = 0x2db;
static mut OPULAB: DWORD = 0x300;       /* opcode numbers: OPPUSHSTATE (.. OPSETSTATE = +9), OPUSERLABEL */
unsafe fn XI() -> i32 { if LEXTI < 0 { LEXT } else { LEXTI } }
static mut xdepth: i32 = 0;
static ccname: [&[u8]; 17] = [b"0\0", b"e\0", b"ne\0", b"l\0", b"g\0", b"le\0", b"ge\0", b"b\0", b"a\0", b"be\0", b"ae\0",
                              b"s\0", b"ns\0", b"p\0", b"np\0", b"o\0", b"no\0"];
unsafe fn xopname(op: DWORD, c: *mut u8, max: i32) { opname_of(op, c, max); }
unsafe fn ssrname(s: DWORD, pre: *const u8) -> bool {   /* front-end symbol (CODEADDR leaves, labels): name pointer at +4 */
    let mut c = [0u8; 80];
    let p = if s != 0 { rd(s + 4) } else { 0 };
    if p != 0 && rstr(p, c.as_mut_ptr(), 80) != 0 { out!("%s%s", pre, c.as_ptr()); return true; }
    false
}
unsafe fn labtup(s: DWORD) -> DWORD { let l = if s != 0 { rd(s + LLABT as u32) } else { 0 }; if l != 0 && kindof(l) == 27 { l } else { 0 } }
unsafe fn xfconst(l: DWORD) {          /* FCONST leaf: 80-bit x87 value at +LFC (`set fcoff`; 14.00: 0x18) */
    let mut w = [0u32; 3];
    let mut d: f64 = 0.0;
    if FCDBG != 0 {
        out!("raw[");
        for i in 0..12u32 { outp!(if i != 0 { z!(" %x") } else { z!("%x") }, rd(l + 4 * i)); }
        out!("]");
    }
    if !readd(l + LFC as u32, &mut w[0]) || !readd(l + LFC as u32 + 4, &mut w[1]) || (FC64 == 0 && !readd(l + LFC as u32 + 8, &mut w[2])) {
        out!("?");
        return;
    }
    if FC64 != 0 { d = f64::from_bits(w[0] as u64 | (w[1] as u64) << 32); out!("%.17g", d); return; }
    asm!("fld tbyte ptr [{0}]", "fstp qword ptr [{1}]", in(reg) w.as_ptr(), in(reg) &mut d as *mut f64, out("st(0)") _);
    out!("%.17g", d);                  /* exact double; c2il.py prints the shortest spelling (and the f form) */
}
unsafe fn xehinfo(e: DWORD) -> bool {  /* 1 if e looks like an ehinfo (kind byte 1..15, small state) */
    let k = if e != 0 { rd(e + 0x10) & 0xff } else { 0 };
    k != 0 && k < 16 && (rd(e + 0x14) < 0x10000 || rd(e + 0x14) == 0xffffffff)
}
unsafe fn xnotes(t: DWORD, k: BYTE, op: DWORD) {
    let mut any = 0;
    macro_rules! NOTE { () => { if pp!(any) != 0 { out!(" "); } else { out!(" ; "); } }; }   /* any++ ? " " : " ; " */
    if k == 18 && (rb(t + LBRCC as u32) & 0xf) != 0 { NOTE!(); out!("cc=%s", ccname[(rb(t + LBRCC as u32) & 0xf) as usize].as_ptr()); }
    if k == 17 && rb(t + LEXT as u32) <= 16 { NOTE!(); out!("cc=%s", ccname[rb(t + LEXT as u32) as usize].as_ptr()); }
    if k == 19 { NOTE!(); out!("intrin=%d", rd(t + XI() as u32) & 0xffff); }
    for side in 0..2 {
        let mut i = 0;
        let mut l = rd(t + (if side != 0 { LDST } else { LSRC }) as u32);
        while l != 0 && i < 16 {
            let lkd = kindof(l);
            if lkd == 3 || lkd == 4 || lkd == 5 || lkd == 9 {
                NOTE!(); out!("%c%d=", (if side != 0 { b'd' } else { b's' }) as i32, i);
                if lkd == 9 { xfconst(l); }
                else if lkd != 4 { out!("&"); }
                else {
                    let s = labtup(rd(l + LPAY as u32));
                    if s != 0 { out!("L%x", s); }
                    else if !ssrname(rd(l + LPAY as u32), z!("")) { out!("?"); }
                }
            }
            i += 1;
            l = rd(l + LNEXT as u32);
        }
    }
    if k == 20 {
        let mut i = 0;
        let mut l = rd(t + LEXT as u32 + 4);
        while l != 0 && i < 100000 { l = rd(l + LCASEN as u32); i += 1; }
        NOTE!(); out!("default=L%x cases=%d", rd(t + LEXT as u32), i);
    }
    let r = if k == 21 && (op >= OPEH && op <= OPEH + 9) { rd(t + LEXT as u32) } else { 0 };
    if r != 0 {
        NOTE!();
        let e = rd(r + 4);
        if op == OPEH + 1 || op == OPEH + 2 { out!("eh{n=%d fl=%x", rd(r), rd(r + 8)); }
        else if op == OPEH { out!("eh{fl=%x", rd(r + 8)); }
        else if op == OPEH + 8 { out!("eh{flag=%x", rd(r)); }
        else if op == OPEH + 5 && !xehinfo(e) {       /* reader form: catch object, type descriptor, flags */
            out!("eh{obj="); if !ssrname(rd(r), z!("")) { out!("%x", rd(r)); }
            out!(" type="); if !ssrname(e, z!("")) { out!("%x", e); }
            out!(" fl=%x", rd(r + 8));
        } else { out!("eh{w=%x,%x,%x", rd(r), e, rd(r + 8)); }
        if xehinfo(e) {
            out!(" state=%d to=%d kind=%d", rd(e + 0x14), rd(e + 0x18), rd(e + 0x10) & 0xff);
            if op == OPEH + 8 && xehinfo(rd(r + 0xc)) { out!(" next=%d", rd(rd(r + 0xc) + 0x14)); }
        }
        if op != OPEH + 8 && op > OPEH + 2 && rd(r + 0xc) != 0 { out!(" try=%x", rd(r + 0xc)); }
        out!("}");
    }
}
unsafe fn dumpilx(mut t: DWORD, max: i32, pf: *const u8) {
    let mut n = 0;
    let mut c = [0u8; 48];
    while t != 0 && pinc!(n, max) {
        let k = kindof(t);
        let f = rb(t + LFLG as u32);
        let op = rd(t + LOP as u32);
        if k == 26 { out!("%sB %x\n", pf, rd(t + LBLK as u32)); }
        else if k == 27 { out!("%sL %x", pf, t); ssrname(rd(t + LLABS as u32), z!(" ")); out!("\n"); }
        else if f & 1 != 0 {
            xopname(op, c.as_mut_ptr(), 48);
            out!("%sI %x %s %d %d |", pf, t, c.as_ptr(), rd(t + LLINE as u32) & 0xffff, rb(t + LLEN as u32) as i32);
            oplist(rd(t + LDST as u32)); out!(" <-"); oplist(rd(t + LSRC as u32));
            if k == 18 && kindof(rd(t + LSRC as u32)) == 4 { out!(" ->"); }
            xnotes(t, k, op);
            out!("\n");
            if k == 20 {
                let mut i = 0;
                let mut l = rd(t + LEXT as u32 + 4);
                while l != 0 && i < 4096 {
                    out!("%sC %x %d %d L%x\n", pf, t, rd(l + LCASE as u32), rd(l + LCASE as u32 + 4), rd(l + LCASE as u32 + 8));
                    if BLEN > BUFSZ - 1024 { flush(); }
                    i += 1;
                    l = rd(l + LCASEN as u32);
                }
            }
            let r = if k == 21 && op == OPEH && xdepth == 0 { rd(t + LEXT as u32) } else { 0 };
            if r != 0 {
                let e = rd(r + 4);            /* unwind action: reader form record+0, later the ehinfo's funclet body */
                let mut l = rd(r);
                if l == 0 && xehinfo(e) && rd(e + 0x34) != 0 { l = rd(rd(rd(rd(e + 0x34) + 8)) + 0x1c); }
                if l != 0 { xdepth += 1; dumpilx(l, 64, z!("T A ")); xdepth -= 1; }
            }
        } else if k >= 13 {
            xopname(op, c.as_mut_ptr(), 48);
            out!("%sP %x %s %x", pf, t, c.as_ptr(), rd(t + LBLK as u32));
            if op == OPULAB { ssrname(rd(t + LBLK as u32), z!(" ")); }
            out!("\n");
        }
        if BLEN > BUFSZ - 1024 { flush(); }
        t = rd(t + LNEXT as u32);
    }
}

/* ---- x87 view ('&' spec, cl 13.10 FPColor): see the C's comment for the T X lines. */
static mut BBIN: i32 = 0x48;
static mut BBSTK: i32 = 0x60;
unsafe fn fpsbv(nm: *const u8, h: DWORD) {
    let mut n = 0;
    let mut x = if h != 0 { rd(h) } else { 0 };
    out!(" %s=", nm);
    while x != 0 && pinc!(n, 4096) {
        if rd(x + 8) != 0 { outp!(if n > 1 { z!(",%x:%x") } else { z!("%x:%x") }, rd(x), rd(x + 8)); }
        x = rd(x + 4);
    }
}
static mut fpseen: [DWORD; 4096] = [0; 4096];
static mut nfpseen: i32 = 0;
unsafe fn fpleaf(l: DWORD) {
    let k = rb(l + 8);
    if k != 1 {          /* a code address whose symbol has +0x20 & 0x10000 (a callee that leaves the x87 stack alone) */
        let s = if k == 4 { rd(l + 0x18) } else { 0 };
        out!(" k%d%s", k as i32, if k == 4 && s != 0 && (rd(s + 0x20) & 0x10000) != 0 { z!("n") } else { z!("") });
        return;
    }
    let s = rd(l + 0x1c);
    let r = rd(l + 0x18);
    out!(" r%s%s.", if (rd(l + 8) >> 16 & 0xf000) == 0x4000 { z!("f") } else { z!("") },
         if rb(l + 0x15) & 0x10 != 0 { z!("x") } else { z!("") });
    if s == 0 { out!("0"); }
    else if rb(s + 4) == 2 {
        out!("%x%s", s, if rd(s + 0x10) != 0 { z!("c") } else { z!("") });
        if (rd(l + 8) >> 16 & 0xf000) == 0x4000 {
            let mut i = 0;
            while i < nfpseen && fpseen[i as usize] != s { i += 1; }
            if i == nfpseen && nfpseen < 4096 { fpseen[nfpseen as usize] = s; nfpseen += 1; }
        }
    } else { out!("s%d", rb(s + 4) as i32); }
    if r != 0 && rb(r + 4) == 1 { out!(".R"); }
}
unsafe fn fplist(nm: *const u8, mut x: DWORD) {
    let mut n = 0;
    out!(" %s=", nm);
    while x != 0 && pinc!(n, 4096) { outp!(if n > 1 { z!(",%x") } else { z!("%x") }, rd(x + 4)); x = rd(x); }
}
unsafe fn dumpfp(mut t: DWORD) {
    let mut n = 0;
    nfpseen = 0;
    while t != 0 && pinc!(n, ilmax) {
        let k = rb(t + 8);
        let f = rb(t + 9);
        let bb = if k == 26 { rd(t + LBLK as u32) } else { 0 };
        if k == 26 && bb != 0 {
            out!("T X B %x %x %x %x %x", t, bb, rd(bb + 0x18), rd(bb + 0x1c), rd(bb + 0x20));
            fpsbv(z!("in"), rd(bb + BBIN as u32)); fpsbv(z!("out"), rd(bb + BBIN as u32 + 4)); fpsbv(z!("u"), rd(bb + BBIN as u32 + 8));
            out!(" stk=");
            let l = rd(bb + BBSTK as u32);
            for i in 0..8u32 { outp!(if i != 0 { z!(",%x") } else { z!("%x") }, if l != 0 { rd(l + 4 * i) } else { 0 }); }
            out!(" p=");
            let (mut i, mut l) = (0, rd(bb + 8));
            while l != 0 && i < 4096 { outp!(if i != 0 { z!(",%x") } else { z!("%x") }, rd(l + 8)); i += 1; l = rd(l + 4); }
            out!(" s=");
            let (mut i, mut l) = (0, rd(bb + 0xc));
            while l != 0 && i < 4096 { outp!(if i != 0 { z!(",%x") } else { z!("%x") }, rd(l + 0xc)); i += 1; l = rd(l); }
            out!("\n");
        } else if k == 27 { out!("T X L %x\n", t); }
        else if f & 1 == 0 { out!("T X N %x %d %x\n", t, k as i32, rd(t + 4)); }
        else {
            out!("T X I %x %x %d %x %d %d %d |", t, rd(t + 4), k as i32, rd(t + 8) >> 16 & 0xffff, rb(t + LLEN as u32) as i32,
                 rb(t + LLEN as u32 + 1) as i32, rd(t + 0x14) & 0xffff);
            let (mut i, mut l) = (0, rd(t + 0x2c));
            while l != 0 && i < 16 { fpleaf(l); i += 1; l = rd(l); }
            out!(" |");
            let (mut i, mut l) = (0, rd(t + 0x28));
            while l != 0 && i < 16 { fpleaf(l); i += 1; l = rd(l); }
            out!("\n");
        }
        if BLEN > BUFSZ - 1024 { flush(); }
        t = rd(t);
    }
    for i in 0..nfpseen as usize {
        let g = fpseen[i];
        out!("T X W %x %d %x %x %x %x", g, rd(g + 0x1c), rd(g + 0x10), rd(g + 4), rd(g + 0x28), rd(g + 0x2c));
        fplist(z!("d"), rd(g + 0x38)); fplist(z!("e"), rd(g + 0x3c));
        out!("\n");
        if BLEN > BUFSZ - 1024 { flush(); }
    }
}

/* ---- globreg view ('^' spec): see the C's comment for the T G lines. */
static mut GLOOPP: i32 = 0x16c;         /* BB -> its loop (13.10 0x9c) */
static mut GSBV32: i32 = 0;
static mut GLOOP: i32 = 0x17e;
static mut GSPB: i32 = 0x1c;
static mut GSPS: i32 = 0x20;
static mut GSPL: i32 = 0x24;
static mut GRHASH: DWORD = 0x10d15090;
static mut GNEW: DWORD = 0x10d12278;    /* 14.00.50727.762 */
unsafe fn gsbv(nm: *const u8, h: DWORD) {      /* h: SBV header, first chunk at [h] */
    let mut n = 0;
    let mut any = 0;
    let mut x = if h != 0 { rd(h) } else { 0 };
    outp!(nm);
    while x != 0 && pinc!(n, 65536) {
        let base = rd(x);
        if GSBV32 != 0 {
            let w = rd(x + 8);
            for b in 0..32u32 { if w >> b & 1 != 0 { outp!(if pp!(any) != 0 { z!(",%x") } else { z!("%x") }, base + b); } }
            x = rd(x + 4);
        } else {
            let lo = rd(x + 4);
            let hi = rd(x + 8);
            for b in 0..32u32 { if lo >> b & 1 != 0 { outp!(if pp!(any) != 0 { z!(",%x") } else { z!("%x") }, base + b); } }
            for b in 0..32u32 { if hi >> b & 1 != 0 { outp!(if pp!(any) != 0 { z!(",%x") } else { z!("%x") }, base + 32 + b); } }
            x = rd(x + 0xc);
        }
    }
}
unsafe fn gleaf(l: DWORD, depth: i32) {
    if l == 0 { out!("-"); return; }
    let k = rb(l + 8);
    let ty = rd(l + 8) >> 16 & 0xffff;
    if k == 1 {
        let x = rd(l + 0x1c);
        if x != 0 && rb(x + 4) == 2 {
            let y = rd(x + 8);
            out!("g%x", rd(x + 0x1c));
            if y != 0 && y != x { out!("=%x", rd(y + 0x1c)); }
            out!("/%x/%x/%x/%x/%d", ty, rd(l + 0x10), rb(l + 0x14) as i32, rb(l + 0x15) as i32,
                 (((rd(rd(l + 0x18) + 0x10) ^ ty) & 0xfff) == 0) as i32);
        } else if x != 0 && rb(x + 4) == 1 { out!("r%d/%x/%x", rd(x + 0x1c), ty, rb(l + 0x15) as i32); }
        else { out!("r?/%x", ty); }
    } else if (k == 5 || k == 6) && depth < 3 {
        out!("m%d(", k as i32); gleaf(rd(l + LMEM as u32 + 8), depth + 1); out!(","); gleaf(rd(l + LMEM as u32 + 12), depth + 1);
        out!(")/%x/%d", ty, (rd(l + LMEM as u32) != 0 || rd(l + LMEM as u32 + 4) != 0) as i32);
    } else if k == 2 || k == 3 { out!("s%x/%x", rd(l + 0x10), ty); }
    else if k == 11 { out!("K"); }
    else { out!(".%d", k as i32); }
}
static mut loops: [DWORD; 4096] = [0; 4096];
static mut nloops: i32 = 0;
unsafe fn dumpg(mut t: DWORD) {
    let mut n = 0;
    nloops = 0;
    while t != 0 && pinc!(n, ilmax) {
        let k = rb(t + 8);
        let f = rb(t + 9);
        let bb = if k == 26 { rd(t + LBLK as u32) } else { 0 };
        if k == 26 && bb != 0 {
            out!("T G B %x %x %d %x p=", t, bb, rd(bb + GLOOP as u32) & 0xffff, rd(bb + 0x18));
            let (mut i, mut l) = (0, rd(bb + 8));
            while l != 0 && i < 4096 { outp!(if i != 0 { z!(",%x") } else { z!("%x") }, rd(l + 8)); i += 1; l = rd(l + 4); }
            out!(" s=");
            let (mut i, mut l) = (0, rd(bb + 0xc));
            while l != 0 && i < 4096 { outp!(if i != 0 { z!(",%x") } else { z!("%x") }, rd(l + 0xc)); i += 1; l = rd(l); }
            gsbv(z!(" i="), rd(bb + 0x48)); gsbv(z!(" o="), rd(bb + 0x4c)); gsbv(z!(" n="), rd(bb + 0x50));
            let l = rd(bb + GLOOPP as u32);
            if l != 0 {       /* the loop and its enclosing loops (+8), once each */
                out!(" L=%x", l);
                let mut g = l;
                while g != 0 && nloops < 4096 {
                    let mut i = 0;
                    while i < nloops && loops[i as usize] != g { i += 1; }
                    if i == nloops { loops[nloops as usize] = g; nloops += 1; }
                    g = rd(g + 8);
                }
            }
            out!("\n");
        } else if k == 27 { out!("T G L %x\n", t); }
        else if f & 1 != 0 {
            out!("T G I %x %x %d %x %x |", t, rd(t + 4), k as i32, f as i32, rd(t + 0x1c));
            let (mut i, mut l) = (0, rd(t + 0x2c));
            while l != 0 && i < 16 { out!(" "); gleaf(l, 0); i += 1; l = rd(l); }
            out!(" |");
            let (mut i, mut l) = (0, rd(t + 0x28));
            while l != 0 && i < 16 { out!(" "); gleaf(l, 0); i += 1; l = rd(l); }
            out!("\n");
        } else if k == 0x1c {
            out!("T G S %x %d", t, rb(t + GSPB as u32) as i32);
            if rb(t + GSPB as u32) != 0 {
                out!(" ");
                let (mut i, mut l) = (0, rd(t + GSPL as u32));
                while l != 0 && i < 4096 { outp!(if i != 0 { z!(",%x") } else { z!("%x") }, rd(rd(l + 4) + 0x1c)); i += 1; l = rd(l); }
            } else { gsbv(z!(" "), rd(t + GSPS as u32)); }
            out!("\n");
        } else if k >= 13 { out!("T G P %x %x %d\n", t, rd(t + 4), k as i32); }
        if BLEN > BUFSZ - 1024 { flush(); }
        t = rd(t);
    }
    for i in 0..0x400u32 {
        let mut n = 0;
        let mut g = rd(GRHASH + delta + 4 * i);
        while g != 0 && n < 65536 {
            let sy = rd(g);
            let y = rd(g + 8);
            let c = rd(g + 0x10);
            out!("T G R %x %x %x %x %d %d %x %x %d %d %d %d %d %d", rd(g + 0x1c), g, if y != 0 { rd(y + 0x1c) } else { 0 }, rd(g + 4),
                 if c != 0 { rd(c + 0x1c) } else { 0 }, rd(g + 0x24), rd(g + 0x28), rd(g + 0x2c), rb(g + 0x34) as i32, rd(g + 0xc),
                 rd(g + 0x40), rd(g + 0x44), if sy != 0 { rb(sy + 4) as i32 } else { 0 }, if sy != 0 { rd(sy + 0x1c) } else { 0 });
            gsbv(z!(" a="), rd(g + 0x20));
            if sy != 0 && rd(sy + 0x34) != 0 { out!(" x=%x", rd(rd(sy + 0x34))); }
            if sy != 0 && rb(sy + 4) == 0xd && rd(sy + 0x28) != 0 { out!(" k=%d,%d", rb(rd(sy + 0x28) + 8) as i32, rd(rd(sy + 0x28) + 0x18)); }
            out!("\n");
            if BLEN > BUFSZ - 1024 { flush(); }
            n += 1;
            g = rd(g + 0x30);
        }
    }
    for i in 0..7u32 { out!("T G N %d", i); gsbv(z!(" "), rd(GNEW + delta + 4 * i)); out!("\n"); }
    for i in 0..nloops as usize {        /* T G O <loop> <enclosing> <header bb +0x14> e=<exit bbs +0x24 list> r=<+0x38> */
        out!("T G O %x %x %x e=", loops[i], rd(loops[i] + 8), rd(loops[i] + 0x14));
        let (mut n, mut l) = (0, rd(loops[i] + 0x24));
        while l != 0 && n < 4096 { outp!(if n != 0 { z!(",%x") } else { z!("%x") }, rd(l)); n += 1; l = rd(l + 4); }
        gsbv(z!(" r="), rd(loops[i] + 0x38));
        out!("\n");
    }
}

include!("force.rs");

/* called from the entry trampoline: pushfd; pushad; push esp; push i; call */
extern "C" fn on_entry(i: i32, r: *mut Regs) {
    unsafe {
        if lkinit != 0 { EnterCriticalSection(lk.as_mut_ptr().cast()); }
        on_entry_(i, r);
        if lkinit != 0 { LeaveCriticalSection(lk.as_mut_ptr().cast()); }
    }
}
static mut on_entry_hint: i32 = 0;
unsafe fn on_entry_(i: i32, r: *mut Regs) {
    let h: *mut Hook = addr_of_mut!(hooks[i as usize]);
    let stk: *mut u32 = addr_of_mut!((*r).slot);   /* esp at function entry: [0] = return address */
    let esp0 = stk as DWORD;
    let tid = GetCurrentThreadId();
    let mut f: *mut Frame = null_mut();
    let me = thr() as usize;
    if i == FHOOK { if FX64 != 0 { force_ncol(r, stk); } else { force_reg(r, stk); } return; }   /* c2force: no event line */
    if i == FSHOOK { if FS64 != 0 { force_slot64(r, stk); } else { force_slot(r, stk); } return; }  /* c2force slots: no event line */
    if i == FKHOOK { force_colours(r, stk); return; }  /* c2force colour order / width */
    if i == FEHOOK {                                 /* c2force colour membership: colorElemental, then its return */
        let rp = flocp(&feret, r, stk);
        if force_elem(r, stk) {
            let mut k = 0;
            while k < MAXDEPTH && frames[k].tid != 0 { k += 1; }
            if k == MAXDEPTH { force_elem_exit(); return; }    /* no exit slot: put the sizes back at once */
            f = addr_of_mut!(frames[k]);
            (*f).hook = i; (*f).esp = rp as DWORD; (*f).ret = ld(rp); (*f).tid = tid; (*f).d = tdep[me];
            st(rp, exits.add(10 * k) as DWORD);
            tdep[me] += 1;
        }
        return;
    }
    if i == FGHOOK {                                 /* c2force riscify: GetReg's entry, then its return */
        fgentry(r, stk);
        if (*h).ne == 0 && (*h).nx == 0 {            /* our own hook: the exit frame, no event line */
            let mut k = 0;
            while k < MAXDEPTH && frames[k].tid != 0 { k += 1; }
            if k == MAXDEPTH { return; }
            f = addr_of_mut!(frames[k]);
            (*f).hook = i; (*f).esp = esp0; (*f).ret = *stk; (*f).tid = tid; (*f).d = tdep[me];
            *stk = exits.add(10 * k) as DWORD;
            tdep[me] += 1;
            return;
        }                                              /* a traced GetReg (scratch's event): its exit forces, then logs */
    }
    if i == FQREG { force_region(); return; }        /* c2force schedule (T32 M4) */
    if i == FCHOOK { force_scratch(r, stk); return; }  /* c2force scratch picks */
    if i == FQPICK { force_pick(r, stk); return; }
    if i == FWHOOK { force_swap(r, stk); return; }   /* c2force operand swaps (T35 M3a) */
    if i == FWPRE { fwmark = 1; return; }
    if flpoint[i as usize] != 0 { force_flow(i, r, stk); return; }   /* c2force cross-block placement */
    if inpt[i as usize] != 0 { force_inline(i, r, stk); return; }   /* c2force inline decisions */
    if i == FFHOOK { force_fpreg(r, stk); if i != FBHOOK { return; } }  /* c2force x87 stack or memory (shares the spill point on 14.00 / 15.00) */
    if i == FBHOOK { force_prio(r, stk); force_spill(r, stk); if (*h).ne == 0 && (*h).exitp == 0 { return; } }  /* prio, spill */
    for k in 0..MAXDEPTH {    /* this thread's frames abandoned by longjmp */
        if frames[k].tid == tid && frames[k].esp <= esp0 { frames[k].tid = 0; tdep[me] -= 1; }
    }
    let depth = tdep[me];
    if (*h).exitp != 0 {
        let mut k = 0;
        while k < MAXDEPTH && frames[(on_entry_hint as usize + k) % MAXDEPTH].tid != 0 { k += 1; }
        if k < MAXDEPTH {
            let slot = (on_entry_hint as usize + k) % MAXDEPTH;
            on_entry_hint = slot as i32 + 1;
            f = addr_of_mut!(frames[slot]);
            (*f).hook = i; (*f).esp = esp0; (*f).ret = *stk; (*f).tid = tid; (*f).d = depth;
            for k in 0..NSAVE { if !readd(stk as u32 + 4 * k as u32, &mut (*f).save[k]) { (*f).save[k] = 0; } }
            *stk = exits.add(10 * slot) as DWORD;
            tdep[me] += 1;
        }
    }
    if !infunc() { return; }            /* `func` filter: another function is being compiled */
    if seq < maxev {
        thrmark(me as i32);
        out!("E %lu %d %d %x %x %x %x %x %x %x %x |", seq, depth, (*h).id,
             (*r).eax, (*r).ecx, (*r).edx, (*r).ebx, (*r).ebp, (*r).esi, (*r).edi, esp0);
        emit((*h).e.as_ptr(), (*h).ne, r, stk, f);
        out!("\n");
        if pend_il != 0 { if pend_x != 0 { dumpilx(pend_il, pend_max, z!("T ")); } else { dumpil(pend_il, pend_max); } pend_il = 0; }
        if pend_fp != 0 { dumpfp(pend_fp); pend_fp = 0; }
        if pend_g != 0 { dumpg(pend_g); pend_g = 0; }
        if eachflush != 0 { flush(); }
    }
    seq += 1;
}

/* called from the common exit stub: (push k) ; pushfd; pushad; push esp; call.  r->slot = k, becomes ret */
unsafe fn on_exit2(r: *mut Regs) {
    let k = (*r).slot as usize;
    let me = thr() as usize;
    let f: *mut Frame = addr_of_mut!(frames[k]);
    let h: *mut Hook = addr_of_mut!(hooks[(*f).hook as usize]);
    (*r).slot = (*f).ret;
    let d = (*f).d;
    if (*f).tid != 0 { (*f).tid = 0; tdep[me] = d; }
    if (*f).hook == FEHOOK { force_elem_exit(); return; }   /* c2force colour membership: no event line */
    if (*f).hook == FGHOOK { force_getreg_exit(r); if (*h).ne == 0 && (*h).nx == 0 { return; } }   /* c2force riscify */
    if flpoint[(*f).hook as usize] != 0 { flexit(f, k as i32, r); return; }   /* c2force cross-block placement */
    if inpt[(*f).hook as usize] != 0 { inexit((*f).hook, r); return; }   /* c2force inline decisions: a site's answers */
    if !infunc() { return; }
    if seq < maxev {
        thrmark(me as i32);
        out!("X %lu %d %d %x %x |", seq, d, (*h).id, (*r).eax, (*r).edx);
        emit((*h).x.as_ptr(), (*h).nx, r, null_mut(), f);
        out!("\n");
        if eachflush != 0 { flush(); }
    }
    seq += 1;
}
extern "C" fn on_exit_(r: *mut Regs) {
    unsafe {
        if lkinit != 0 { EnterCriticalSection(lk.as_mut_ptr().cast()); }
        on_exit2(r);
        if lkinit != 0 { LeaveCriticalSection(lk.as_mut_ptr().cast()); }
    }
}

unsafe fn put32(p: *mut u8, v: DWORD) -> *mut u8 { (p as *mut u32).write_unaligned(v); p.add(4) }
unsafe fn rel(p: *mut u8, op: BYTE, to: DWORD) -> *mut u8 { *p = op; let p = p.add(1); put32(p, to - (p as DWORD + 4)) }

unsafe fn parsespec(mut t: *const u8, s: *mut Spec) -> bool {
    let mut e: *mut u8 = null_mut();
    *s = core::mem::zeroed();
    let s = &mut *s;
    let mut i = 0;
    while i < 8 { if strncmp(t, regn[i].as_ptr(), 3) == 0 { s.base = i as i32; t = t.add(3); break; } i += 1; }
    if i == 8 {
        match *t { b's' => s.base = 8, b'a' => s.base = 9, b'g' => s.base = 10, b't' => s.base = 11, _ => return false }
        s.idx = strtoul(t.add(1), &mut e, if s.base >= 10 { 16 } else { 0 });
        t = e;
    }
    while (*t == b'>' || *t == b'~') && (s.nder as usize) < MAXDER {
        let j = s.nder as usize;
        s.tbl[j] = (*t == b'~') as u8;
        s.der[j] = if *t == b'~' { strtoul(t.add(1), &mut e, 16) as i32 } else { strtol(t.add(1), &mut e, 0) };
        s.nder += 1;
        t = e;
    }
    match *t {
        b'#' => s.n = strtol(t.add(1), &mut e, 0),
        b'$' => s.n = -1,
        b'%' => s.n = if *t.add(1) == b'+' { -4 } else { -2 },
        b'!' => s.n = if *t.add(1) == b'+' { -5 } else { -3 },
        b'&' => s.n = -6,
        b'^' => s.n = -7,
        b'*' => {          /* *N[:W1[:W2]]: default words +8 and +0xc; one offset: that word only */
            s.n = -100 - strtol(t.add(1), &mut e, 0); s.w1 = 8; s.w2 = 12; s.nx = 0;
            if *e == b':' { s.w1 = strtol(e.add(1), &mut e, 0); s.w2 = -1; if *e == b':' { s.w2 = strtol(e.add(1), &mut e, 0); } }
            if *e == b':' { s.nx = strtol(e.add(1), &mut e, 0); }   /* *N:W1:W2:NEXT: the next pointer at +NEXT */
        }
        _ => {}
    }
    true
}

unsafe fn setvar(nm: *const u8, v: DWORD) {
    let vi = v as i32;
    match core::ffi::CStr::from_ptr(nm.cast()).to_bytes() {
        b"base" => imgbase = v,
        b"regname" => REGNAME = v,
        b"opname" => OPNAME = v,
        b"opcount" => OPCOUNT = v,
        b"blk" => LBLK = vi,
        b"len" => LLEN = vi,
        b"mem" => LMEM = vi,
        b"ext" => LEXT = vi,
        b"labtup" => LLABT = vi,
        b"fcoff" => LFC = vi,
        b"fcdbg" => FCDBG = vi,
        b"brcc" => LBRCC = vi,
        b"extin" => LEXTI = vi,
        b"labsym" => LLABS = vi,
        b"casen" => LCASE = vi,
        b"casenx" => LCASEN = vi,
        b"fc64" => FC64 = vi,
        b"ehop" => OPEH = v,
        b"ulabop" => OPULAB = v,
        b"fename" => { FENAME = vi; out!("# fename %d\n", FENAME); }   /* marker: this DLL knows it */
        b"fpdump" => out!("# fpdump %d\n", vi),                         /* marker: this DLL has the '&' dump */
        b"bbin" => BBIN = vi,
        b"bbstk" => BBSTK = vi,
        b"gdump" => out!("# gdump %d\n", vi),                           /* marker: this DLL has the '^' dump */
        b"gsbv32" => GSBV32 = vi,
        b"gloop" => GLOOP = vi,
        b"grhash" => GRHASH = v,
        b"gnew" => GNEW = v,
        b"gspb" => GSPB = vi,
        b"gloopp" => GLOOPP = vi,
        b"gsps" => GSPS = vi,
        b"gspl" => GSPL = vi,
        b"curfunc" => CURFUNC = v,
        b"curfunctls" => CURFUNCTLS = v,
        b"cfname" => CFNAME = vi,
        b"licon" => LICON = vi,
        b"snstr" => SNSTR = vi,
        b"lnext" => LNEXT = vi,
        b"lop" => LOP = vi,
        b"lkind" => LKIND = vi,
        b"lflg" => LFLG = vi,
        b"lline" => LLINE = vi,
        b"lsrc" => LSRC = vi,
        b"ldst" => LDST = vi,
        b"ltyw" => LTYW = vi,
        b"lpay" => LPAY = vi,
        b"lpay2" => LPAY2 = vi,
        b"sname" => SNAME = vi,
        b"skind" => SKIND = vi,
        b"snum" => SNUM = vi,
        b"ilraw" => ILRAW = vi,
        b"ilsymw" => { ILSYMW = vi; out!("# ilsymw %x\n", ILSYMW); }
        b"lmd" => LMD = vi,
        b"ilnum" => ILNUM = vi,
        b"lmb" => LMB = vi,
        b"lmi" => LMI = vi,
        b"lms" => LMS = vi,
        b"tlsidx" => TLSIDX = v,
        b"regavail" => REGAVAIL = v,      /* c2force: _regAvail[9] */
        b"ilpas" => { ILPAS = vi; out!("# ilpas %x\n", ILPAS); }   /* marker: this DLL knows it */
        _ => {}
    }
}

unsafe fn install(base: *mut u8) {
    let mut path = [0u8; 260];
    let mut line = [0u8; 4096];
    let mut old: DWORD = 0;
    if GetEnvironmentVariableA(z!("C2TRACE_CFG"), path.as_mut_ptr(), 260) == 0 { return; }
    let fp = fopen(path.as_ptr(), z!("r"));
    if fp.is_null() { return; }
    let ln = line.as_mut_ptr();
    while !fgets(ln, 4096, fp).is_null() {
        let mut a = [0u8; 64];
        let mut h: *mut Hook = if nhooks != 0 { addr_of_mut!(hooks[nhooks as usize - 1]) } else { null_mut() };
        if sscanf(ln, z!("%63s"), a.as_mut_ptr()) != 1 || a[0] == b'#' { continue; }
        let ap = a.as_ptr();
        if eq(ap, z!("hook")) && (nhooks as usize) < MAXHOOK {
            h = addr_of_mut!(hooks[nhooks as usize]);
            core::ptr::write_bytes(h, 0, 1);
            if sscanf(ln, z!("hook %d %lx %d %d"), &mut (*h).id, &mut (*h).rva, &mut (*h).steal, &mut (*h).exitp) == 4 { nhooks += 1; }
        } else if eq(ap, z!("e")) && !h.is_null() && ((*h).ne as usize) < MAXSPEC {
            sscanf(ln, z!("e %63s"), a.as_mut_ptr());
            if parsespec(a.as_ptr(), addr_of_mut!((*h).e[(*h).ne as usize])) { (*h).ne += 1; }
        } else if eq(ap, z!("x")) && !h.is_null() && ((*h).nx as usize) < MAXSPEC {
            sscanf(ln, z!("x %63s"), a.as_mut_ptr());
            if parsespec(a.as_ptr(), addr_of_mut!((*h).x[(*h).nx as usize])) { (*h).nx += 1; }
        } else if eq(ap, z!("i")) && !h.is_null() && (*h).ni < 8 {
            let k = (*h).ni as usize;
            if sscanf(ln, z!("i %d %d %d %lx"), &mut (*h).ilen[k], &mut (*h).kind[k], &mut (*h).cc[k], &mut (*h).tgt[k]) == 4 { (*h).ni += 1; }
        } else if eq(ap, z!("max")) {
            sscanf(ln, z!("max %lu"), addr_of_mut!(maxev));
        } else if eq(ap, z!("ilmax")) {
            sscanf(ln, z!("ilmax %d"), addr_of_mut!(ilmax));
        } else if eq(ap, z!("set")) {
            let mut nm = [0u8; 32];
            let mut v: u32 = 0;
            if sscanf(ln, z!("set %31s %lx"), nm.as_mut_ptr(), &mut v) == 2 { setvar(nm.as_ptr(), v); }
        } else if eq(ap, z!("kind")) {             /* kind <native> <14.00>: map a build's kind numbers */
            let (mut a1, mut a2) = (0u32, 0u32);
            if kmapset == 0 { for q in 0..256 { kmap[q] = (200 + (q & 0x3f)) as BYTE; } kmapset = 1; }
            if sscanf(ln, z!("kind %lx %lx"), &mut a1, &mut a2) == 2 && a1 < 256 { kmap[a1 as usize] = a2 as BYTE; }
        } else if eq(ap, z!("op")) {
            let mut nm = [0u8; 20];
            let mut v: u32 = 0;
            if sscanf(ln, z!("op %lx %19s"), &mut v, nm.as_mut_ptr()) == 2 && v >= OPCOUNT && v - OPCOUNT < 1024 {
                strcpy(opx[(v - OPCOUNT) as usize].as_mut_ptr(), nm.as_ptr());
            }
        } else if !install_force(ln, ap) {
            if eq(ap, z!("func")) && (nffilt as usize) < MAXFF {
                if sscanf(ln, z!("func %1023s"), ffilt[nffilt as usize].as_mut_ptr()) == 1 { nffilt += 1; }
            } else if eq(ap, z!("flush")) { eachflush = 1; }
        }
    }
    fclose(fp);
    if GetEnvironmentVariableA(z!("C2TRACE_LOG"), path.as_mut_ptr(), 260) != 0 {
        logf = CreateFileA(path.as_ptr(), 0x40000000, 1, null_mut(), 2, 0, null_mut());   /* GENERIC_WRITE, FILE_SHARE_READ, CREATE_ALWAYS */
    }
    logcap = 4096u64 << 20;
    if GetEnvironmentVariableA(z!("C2TRACE_MAXLOG_MB"), path.as_mut_ptr(), 260) != 0 { logcap = (atoi(path.as_ptr()) as i64 as u64) << 20; }
    InitializeCriticalSection(lk.as_mut_ptr().cast()); lkinit = 1;
    delta = base as DWORD - imgbase;
    out!("# c2trace base %x hooks %d\n", base as DWORD, nhooks);
    if nffilt != 0 { out!("# func %d\n", nffilt); }   /* marker: this DLL filters by function (`func`) */
    install_points();

    let code = VirtualAlloc(null_mut(), 64 * MAXHOOK + 10 * MAXDEPTH + 64, 0x1000, 0x40) as *mut u8;   /* MEM_COMMIT, PAGE_EXECUTE_READWRITE */
    if code.is_null() { return; }
    /* common exit stub */
    let common = code;
    let mut p = code;
    *p = 0x9c; *p.add(1) = 0x60; *p.add(2) = 0x54; p = p.add(3);          /* pushfd; pushad; push esp */
    p = rel(p, 0xe8, on_exit_ as *const () as usize as DWORD);
    *p = 0x83; *p.add(1) = 0xc4; *p.add(2) = 0x04; p = p.add(3);          /* add esp,4 */
    *p = 0x61; *p.add(1) = 0x9d; *p.add(2) = 0xc3;                         /* popad; popfd; ret */
    exits = code.add(32);
    for k in 0..MAXDEPTH {                          /* push k ; jmp common  (10 bytes each) */
        let p = exits.add(10 * k);
        *p = 0x68; put32(p.add(1), k as DWORD);
        rel(p.add(5), 0xe9, common as DWORD);
    }
    p = exits.add(10 * MAXDEPTH);
    for i in 0..nhooks as usize {
        let h = &hooks[i];
        let tgt = base.add(h.rva as usize);
        let tr = p;
        if h.steal < 5 || h.steal > 24 { continue; }
        *p = 0x9c; *p.add(1) = 0x60; *p.add(2) = 0x54; p = p.add(3);      /* pushfd; pushad; push esp */
        *p = 0x68; p = put32(p.add(1), i as DWORD);                        /* push i */
        p = rel(p, 0xe8, on_entry as *const () as usize as DWORD);
        *p = 0x83; *p.add(1) = 0xc4; *p.add(2) = 0x08; p = p.add(3);      /* add esp,8 */
        *p = 0x61; *p.add(1) = 0x9d; p = p.add(2);                         /* popad; popfd */
        if flpoint[i] != 0 && flret[i] >= 0 {       /* c2force flow: a skippable entry: jmp [jt] (the copy, or ret N) */
            let st_ = p.add(6);
            *p = 0xff; *p.add(1) = 0x25; p = put32(p.add(2), addr_of_mut!(fljt[i]) as DWORD);
            if flret[i] != 0 { *st_ = 0xc2; *st_.add(1) = flret[i] as BYTE; *st_.add(2) = (flret[i] >> 8) as BYTE; p = p.add(3); }
            else { *st_ = 0xc3; p = p.add(1); }
            flstub[i] = st_ as DWORD;
            fljt[i] = p as DWORD;
            flcopy[i] = fljt[i];
        }
        if h.ni == 0 { core::ptr::copy_nonoverlapping(tgt, p, h.steal as usize); p = p.add(h.steal as usize); }   /* displaced prologue */
        else {
            let mut src = tgt;
            for j in 0..h.ni as usize {       /* rel branches re-encoded as rel32 to the same target */
                let to = base as DWORD + h.tgt[j];
                if h.kind[j] == 0 { core::ptr::copy_nonoverlapping(src, p, h.ilen[j] as usize); p = p.add(h.ilen[j] as usize); }
                else if h.kind[j] == 1 { *p = 0x0f; p = rel(p.add(1), (0x80 + h.cc[j]) as BYTE, to); }
                else { p = rel(p, if h.kind[j] == 2 { 0xe9 } else { 0xe8 }, to); }
                src = src.add(h.ilen[j] as usize);
            }
        }
        p = rel(p, 0xe9, tgt as DWORD + h.steal as DWORD);
        VirtualProtect(tgt.cast(), h.steal as usize, 0x40, &mut old);
        rel(tgt, 0xe9, tr as DWORD);
        for k in 5..h.steal as usize { *tgt.add(k) = 0xcc; }
        VirtualProtect(tgt.cast(), h.steal as usize, old, &mut old);
    }
    FlushInstructionCache(GetCurrentProcess(), null(), 0);
    flush();
}

/* An exception in c2 ends the compile in C1001; a vectored handler records the first few faults raised inside c2.dll's
 * own code, and DllMain's detach writes them before `# end seq` (see the C). */
static mut fault_txt: [[u8; 256]; 4] = [[0; 256]; 4];
static nfault: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);
unsafe extern "system" fn fault_log(ep: *mut *mut u32) -> i32 {
    let er = *ep;                           /* EXCEPTION_RECORD */
    let c = *ep.add(1);                     /* CONTEXT (x86) */
    let code = *er;
    let a = *er.add(3);                     /* ExceptionAddress */
    let np = *er.add(4);                    /* NumberParameters */
    let me = GetModuleHandleA(z!("c2trace.dll")) as DWORD;
    if code == 0x406D1388 || code == 0x40010006 || (me != 0 && a >= me && a < me + 0x100000) { return 0; }
    let k = nfault.fetch_add(1, core::sync::atomic::Ordering::SeqCst) as DWORD   /* InterlockedIncrement - 1 */;
    if k < 4 {
        let cw = |o: usize| *c.add(o / 4);
        snp!(fault_txt[k as usize].as_mut_ptr(), 255, "# exception %08lx at %08lx (c2 va: less delta) %s %08lx eax %lx ebx %lx ecx %lx edx %lx esi %lx edi %lx ebp %lx esp %lx seq %lu\n",
             code, a,
             if code == 0xC0000005 && np >= 2 { if *er.add(5) != 0 { z!("writing") } else { z!("reading") } } else { z!("info") },
             if np >= 2 { *er.add(6) } else { 0 },
             cw(0xb0), cw(0xa4), cw(0xac), cw(0xa8), cw(0xa0), cw(0x9c), cw(0xb4), cw(0xc4), seq);
    }
    0
}

#[no_mangle]
pub unsafe extern "system" fn DllMain(hi: HANDLE, reason: u32, _res: *mut c_void) -> i32 {
    if reason == 1 {                         /* DLL_PROCESS_ATTACH */
        let c2 = GetModuleHandleA(z!("c2.dll"));
        DisableThreadLibraryCalls(hi);
        if !c2.is_null() { install(c2 as *mut u8); }
        if !c2.is_null() && logf != INVALID_HANDLE_VALUE { AddVectoredExceptionHandler(1, fault_log); }
        if lkinit != 0 { AddVectoredExceptionHandler(1, probe_veh); }   /* readd's guard, ahead of fault_log */
    } else if reason == 0 {                  /* DLL_PROCESS_DETACH */
        if logf != INVALID_HANDLE_VALUE {
            let n = nfault.load(core::sync::atomic::Ordering::SeqCst);
            let mut k = 0;
            while k < n && k < 4 { out!("\n%s", fault_txt[k as usize].as_ptr()); k += 1; }
            if n > 4 { out!("# exceptions in c2: %ld (the first 4 above)\n", n); }
            out!("# end seq %lu\n", seq);
            flush(); CloseHandle(logf); logf = INVALID_HANDLE_VALUE;
        }
    }
    1
}
