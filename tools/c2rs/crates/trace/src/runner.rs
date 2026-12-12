//! Native c2trace runner for 17.00 x64 on Windows (tools/c2trace.py + c2build.py + msvc.py).

use c2core::capstone::{Disassembler, CS_GRP_CALL, CS_GRP_INT, CS_GRP_JUMP, CS_GRP_RET};
use c2core::pe::PeImage;
use c2core::{die, func_pat, repo_root, Build};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

#[derive(Clone, Debug)]
struct SymRow {
    va: u64,
    size: u64,
    symbol: String,
    flags: String,
    pdb: Option<String>,
}

pub struct C2Image {
    pub pe: PeImage,
    pub base: u64,
    pub text_hdr_vsize: u64,
    rows: Vec<SymRow>,
    by_va: BTreeMap<u64, usize>,
    by_sym: BTreeMap<String, usize>,
    starts: Vec<u64>,
    has_table: bool,
}

#[derive(Clone, Debug)]
pub struct HookSpec {
    pub va: u64,
    pub name: String,
    pub entry: bool,
    fn_row: SymRow,
    pub e: Vec<String>,
    pub x: Vec<String>,
}

/// Case-insensitive path component lookup, matching `c2build.tcpath`.
pub fn tcpath(base: &Path, parts: &[&str]) -> PathBuf {
    let mut p = base.to_path_buf();
    for &part in parts {
        for qpart in part.replace('\\', "/").split('/').filter(|s| !s.is_empty()) {
            let mut q = p.join(qpart);
            if !q.exists() && p.is_dir() {
                let low = qpart.to_ascii_lowercase();
                if let Ok(rd) = std::fs::read_dir(&p) {
                    let mut hits: Vec<String> = rd
                        .flatten()
                        .filter_map(|e| {
                            let n = e.file_name().to_string_lossy().into_owned();
                            if n.to_ascii_lowercase() == low {
                                Some(n)
                            } else {
                                None
                            }
                        })
                        .collect();
                    hits.sort();
                    if let Some(first) = hits.first() {
                        q = p.join(first);
                    }
                }
            }
            p = q;
        }
    }
    p
}

fn toolchain_dir(root: &Path, build_name: &str, trace: bool) -> PathBuf {
    let name = format!("c2-{}{}", build_name, if trace { "-trace" } else { "" });
    root.join("work").join("toolchain").join(name)
}

impl C2Image {
    pub fn load(root: &Path, b: &Build) -> Result<Self, String> {
        let tc = toolchain_dir(root, &b.name, false);
        let c2_path = tcpath(&tc, &["VC", "Bin", "c2.dll"]);
        let pe = PeImage::load(&c2_path)?;
        let base = pe.image_base;
        let text_hdr_vsize = b
            .get("patch")
            .and_then(|p| p.get("text_vsize"))
            .and_then(|v| v.as_str())
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0x1D6BAB);

        let mut rows = Vec::new();
        let mut by_va = BTreeMap::new();
        let mut by_sym = BTreeMap::new();

        if let Some(tbl) = &b.table {
            if let Some(funcs) = tbl.get("functions").and_then(|v| v.as_object()) {
                for (sym, v) in funcs {
                    let arr = v.as_array();
                    let rva = arr
                        .and_then(|a| a.first())
                        .and_then(|x| x.as_str())
                        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                        .unwrap_or(0);
                    let size = arr.and_then(|a| a.get(1)).and_then(|x| x.as_u64()).unwrap_or(0);
                    let pdb = arr
                        .and_then(|a| a.get(3))
                        .and_then(|x| x.as_str())
                        .filter(|&s| s.starts_with('?') && s != sym)
                        .map(|s| s.to_string());
                    let va = base + rva;
                    let idx = rows.len();
                    rows.push(SymRow {
                        va,
                        size,
                        symbol: sym.clone(),
                        flags: "function".to_string(),
                        pdb,
                    });
                    by_va.entry(va).or_insert(idx);
                    by_sym.entry(sym.clone()).or_insert(idx);
                }
            }
            if let Some(probes) = tbl.get("probes").and_then(|v| v.as_object()) {
                for (va_hex, lbl) in probes {
                    let va = u64::from_str_radix(va_hex.trim_start_matches("0x"), 16).unwrap_or(0);
                    let sym = lbl.as_str().unwrap_or("").to_string();
                    let idx = rows.len();
                    rows.push(SymRow {
                        va,
                        size: 16,
                        symbol: sym.clone(),
                        flags: "probe".to_string(),
                        pdb: None,
                    });
                    by_va.entry(va).or_insert(idx);
                    by_sym.entry(sym).or_insert(idx);
                }
            }
        }

        let csv_path = root.join("work").join("index").join(&b.name).join("c2.dll.csv");
        if csv_path.is_file() {
            if let Ok(bytes) = std::fs::read(&csv_path) {
                let text = String::from_utf8_lossy(&bytes);
                let mut lines = text.lines();
                if let Some(hdr) = lines.next() {
                    let cols: Vec<&str> = hdr.trim_end_matches('\r').split(',').collect();
                    let ci = |name: &str| cols.iter().position(|&c| c == name);
                    if let (Some(c_va), Some(c_sz), Some(c_sym)) =
                        (ci("va"), ci("size"), ci("symbol"))
                    {
                        let c_flg = ci("flags");
                        for ln in lines {
                            let parts: Vec<&str> = ln.trim_end_matches('\r').split(',').collect();
                            if parts.len() <= c_va.max(c_sz).max(c_sym) {
                                continue;
                            }
                            let Ok(va) = u64::from_str_radix(
                                parts[c_va].trim().trim_start_matches("0x"),
                                16,
                            ) else {
                                continue;
                            };
                            let size = parts[c_sz].trim().parse::<u64>().unwrap_or(0);
                            let sym = parts[c_sym].to_string();
                            let flags = c_flg
                                .and_then(|f| parts.get(f))
                                .map(|s| s.to_string())
                                .unwrap_or_default();
                            if !by_va.contains_key(&va) {
                                let idx = rows.len();
                                rows.push(SymRow {
                                    va,
                                    size,
                                    symbol: sym.clone(),
                                    flags,
                                    pdb: None,
                                });
                                by_va.insert(va, idx);
                                by_sym.entry(sym).or_insert(idx);
                            }
                        }
                    }
                }
            }
        }

        for (idx, r) in rows.iter().enumerate() {
            if let Some(pdb) = &r.pdb {
                by_sym.entry(pdb.clone()).or_insert(idx);
            }
        }

        let starts: Vec<u64> = by_va.keys().copied().collect();
        Ok(Self {
            pe,
            base,
            text_hdr_vsize,
            rows,
            by_va,
            by_sym,
            starts,
            has_table: b.table.is_some(),
        })
    }

    fn func_by_sym(&self, key: &str) -> Option<&SymRow> {
        if let Some(&idx) = self.by_sym.get(key) {
            return Some(&self.rows[idx]);
        }
        if (key.starts_with('@') || key.starts_with('_'))
            && self.by_sym.keys().any(|k| k.starts_with('?'))
        {
            let base = key[1..].split('@').next().unwrap_or("");
            let prefix = format!("?{}@@Y", base);
            let hits: Vec<usize> = self
                .by_sym
                .iter()
                .filter(|(k, _)| k.starts_with(&prefix))
                .map(|(_, &idx)| idx)
                .collect();
            if hits.len() == 1 {
                return Some(&self.rows[hits[0]]);
            }
        }
        None
    }

    fn containing(&self, va: u64) -> Option<SymRow> {
        let k = self.starts.partition_point(|&s| s <= va);
        if k > 0 {
            let r = &self.rows[self.by_va[&self.starts[k - 1]]];
            if va < r.va + r.size {
                return Some(r.clone());
            }
        }
        if self.has_table
            && va >= self.base + 0x1000
            && va < self.base + self.text_hdr_vsize + 0x1000
        {
            return Some(SymRow {
                va,
                size: 16,
                symbol: format!("{:08x}", va),
                flags: "address".to_string(),
                pdb: None,
            });
        }
        None
    }

    fn parse_hook(&self, cs32: &Disassembler, text: &str) -> Result<HookSpec, String> {
        let (lhs, xspecs) = text.split_once("/x").unwrap_or((text, ""));
        let (name, specs) = lhs.split_once('=').unwrap_or((lhs, ""));
        let (base_s, off_s) = name.split_once('+').unwrap_or((name, ""));
        let mut va = if let Ok(v) = u64::from_str_radix(base_s.trim(), 16) {
            v
        } else {
            self.func_by_sym(base_s)
                .ok_or_else(|| format!("no c2 function {}", base_s))?
                .va
        };
        if !off_s.is_empty() {
            let off_t = off_s.trim();
            let off = if let Some(h) = off_t.strip_prefix("0x").or_else(|| off_t.strip_prefix("0X"))
            {
                u64::from_str_radix(h, 16)
            } else if off_t.starts_with('0') && off_t.len() > 1 {
                u64::from_str_radix(&off_t[1..], 8)
            } else {
                off_t.parse::<u64>()
            }
            .map_err(|e| format!("bad offset {}: {}", off_s, e))?;
            va += off;
        }
        let fn_row = self
            .containing(va)
            .ok_or_else(|| format!("{:08x} is not inside a known c2 function", va))?;
        let mut entry = fn_row.va == va;
        let sym = if entry {
            fn_row.symbol.clone()
        } else {
            format!("{}+0x{:x}", fn_row.symbol, va - fn_row.va)
        };
        let loose = fn_row.flags == "probe" || fn_row.flags == "address";
        if loose {
            entry = fn_row.flags == "address" && !xspecs.is_empty();
        }
        if !xspecs.is_empty() && !entry {
            return Err(format!("{}: exit specs need a function-entry hook", sym));
        }
        if !entry && !loose {
            let bytes = self
                .pe
                .read_bytes_va(fn_row.va, fn_row.size as usize)
                .unwrap_or(&[]);
            let insns = cs32.disasm_all(bytes, fn_row.va);
            if !insns.iter().any(|i| i.address == va) {
                return Err(format!("{} ({:08x}) is not an instruction boundary", sym, va));
            }
        }
        Ok(HookSpec {
            va,
            name: sym,
            entry,
            fn_row,
            e: specs
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect(),
            x: xspecs
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect(),
        })
    }

    fn steal_len(
        &self,
        cs32: &Disassembler,
        va: u64,
    ) -> Result<(usize, Vec<(u16, u8, u8, u64)>), String> {
        let code = self.pe.read_bytes_va(va, 32).unwrap_or(&[]);
        let mut n = 0usize;
        let mut ins = Vec::new();
        for i in cs32.disasm_all(code, va) {
            let is_ret = i.groups.contains(&CS_GRP_RET);
            let is_int = i.groups.contains(&CS_GRP_INT);
            let is_jmp = i.groups.contains(&CS_GRP_JUMP);
            let is_call = i.groups.contains(&CS_GRP_CALL);
            if is_ret
                || is_int
                || ((is_jmp || is_call) && i.imm0.is_none())
                || matches!(
                    i.mnemonic.as_str(),
                    "jecxz" | "jcxz" | "loop" | "loope" | "loopne"
                )
            {
                return Err(format!(
                    "{:08x}: cannot displace {} {} from the hooked prologue",
                    i.address, i.mnemonic, i.op_str
                ));
            }
            let (kind, cc) = if is_call {
                (3u8, 0u8)
            } else if i.mnemonic == "jmp" {
                (2u8, 0u8)
            } else if is_jmp {
                let b0 = i.bytes[0];
                let cc = if (0x70..=0x7f).contains(&b0) {
                    b0 - 0x70
                } else {
                    i.bytes.get(1).copied().unwrap_or(0x80).wrapping_sub(0x80)
                };
                (1u8, cc)
            } else {
                (0u8, 0u8)
            };
            let tgt = if kind != 0 {
                (i.imm0.unwrap() as u64).wrapping_sub(self.base)
            } else {
                0
            };
            ins.push((i.size, kind, cc, tgt));
            n += i.size as usize;
            if n >= 5 || kind == 2 {
                break;
            }
        }
        if n < 5 {
            return Err(format!("{:08x}: function too short to hook", va));
        }
        if let Some(row) = self.containing(va) {
            if row.va + row.size < va + n as u64 {
                return Err(format!(
                    "{:08x}: the 5-byte detour would run past the end of {}",
                    va, row.symbol
                ));
            }
            let fbytes = self
                .pe
                .read_bytes_va(row.va, row.size as usize)
                .unwrap_or(&[]);
            for i in cs32.disasm_all(fbytes, row.va) {
                if i.groups.contains(&CS_GRP_JUMP) {
                    if let Some(imm) = i.imm0 {
                        let uimm = imm as u64;
                        if va < uimm && uimm < va + n as u64 {
                            return Err(format!(
                                "{:08x} branches into the hooked prologue of {:08x}",
                                i.address, va
                            ));
                        }
                    }
                }
            }
        }
        Ok((n, ins))
    }

    /// Resolve `tools/icount.py`'s `PIPE` (+ `FINE` with `fine`, + `PIPE_X64` on x64 builds) into `(short_name, va, symbol)`.
    pub fn resolve_icount_passes(&self, b: &Build, fine: bool) -> Result<Vec<(String, u64, String)>, String> {
        const PIPE: &[&str] = &[
            "MscRVO",
            "Inline",
            "FgSimpleFoldCmps",
            "FgDFOReorderLoopRecog",
            "OptFuncExpr",
            "GlobalOptimize",
            "GoptCanonicalize",
            "GoptReverseCopyProp",
            "GdfRemoveDeadStores",
            "GoptSingleUseCopyProp",
            "LurUnroll",
            "GoptConstantFoldCompareBlk",
            "HshBuildTable",
            "GdfInsertArtificialAssigns",
            "GdfInsertAssertions",
            "GoptRemoveAssumes",
            "LoptInitFunc",
            "LoptStrengthReduce",
            "LoptOptimizeLandingPadPhase1",
            "LoptLinearFunctionTestReplace",
            "LoptHoistFinalValues",
            "LoptTermFunc",
            "GdfCalcAvail",
            "GoptLocalCopyPropagation",
            "GoptCleanUp",
            "GoptTermFunc",
            "ItfFuncInterf2",
            "Half",
            "GrgIdentifyCandidates",
            "Opeq",
            "SizeOpt",
            "Mul2Shift",
            "AddrModes",
            "MscBuildQuestion",
            "dop2_Codegen",
            "FgReturnValueMerge",
            "Lower",
            "MscProcessParams",
            "Peeps",
            "FgEarlyTailDup",
            "Globregs",
            "Color",
            "RewriteAsReal",
            "RegSimpleAssign",
            "RegSimpleAssignBody",
            "Riscify",
            "MdmAvoidMOBStalls",
            "Sizeext",
            "MdmInsertEntryExit",
            "FgDoLateFlowOpts",
            "LoFinalLower",
            "LateGlobalOptimize",
            "LoFinishFinalLower",
            "FgCodeMotion",
            "FgCoalesceLabels",
            "MscClean",
            "Schedule",
            "MdmSuperHack",
            "FgLowerSwitches",
            "MdmEnsureNotEndInCall",
            "EncEmitFunc",
            "Encode",
        ];
        const PIPE_X64: &[(&str, &str)] = &[
            ("MscRVOProcessFunc", "?MscRVOProcessFunc@@YIXPAUtagFUNC@@@Z"),
            ("FgDFOReorderLoopRecogEx", "?FgDFOReorderLoopRecogEx@@YIXPAUtagFUNC@@HH@Z"),
            ("SsaOptimize", "?SsaOptimize@@YIXPAUtagFUNC@@HHHHHH@Z"),
            ("WpaRangeGlobopt", "?WpaRangeGlobopt@@YIXPAUtagFUNC@@@Z"),
            ("SsaOptimizeEnd", "?SsaOptimizeEnd@@YIXPAUtagFUNC@@@Z"),
            ("Vectorize", "?Vectorize@@YIXPAUtagFUNC@@@Z"),
            ("Vectorize_Finish", "?Vectorize_Finish@@YIXPAUtagFUNC@@@Z"),
            ("MscAvoidStoreForwardStalls", "?MscAvoidStoreForwardStalls@@YI_NPAUtagFUNC@@@Z"),
            ("GoptQuickConstantFoldCompare", "?GoptQuickConstantFoldCompare@@YIXPAUtagFUNC@@@Z"),
            ("NColor", "?NColor@@YIXPAUtagFUNC@@@Z"),
            ("Schedule", "?Schedule@@YIXPAUtagFUNC@@H@Z"),
            ("Encode", "?Encode@@YIXPAUtagFUNC@@@Z"),
        ];

        let cs32 = Disassembler::new(false)?;
        let mut out: Vec<(String, u64, String)> = Vec::new();
        let mut seen: BTreeSet<u64> = BTreeSet::new();

        const FINE: &[&str] = &["GoptOptimizeBlock", "GoptOptimizeLoop"];
        for &n in PIPE.iter().chain(if fine { FINE } else { &[] }) {
            let pat = Regex::new(&format!(r"^[@_?]{}@", regex::escape(n)))
                .map_err(|e| format!("icount pass regex {}: {}", n, e))?;
            let mut hits: BTreeMap<u64, String> = BTreeMap::new();
            for (k, &idx) in &self.by_sym {
                if pat.is_match(k) {
                    let va = self.rows[idx].va;
                    hits.entry(va).or_insert_with(|| k.clone());
                }
            }
            if hits.len() != 1 {
                continue;
            }
            let (va, sym) = hits.into_iter().next().unwrap();
            if seen.contains(&va) {
                continue;
            }
            if self.steal_len(&cs32, va).is_err()
                || self.parse_hook(&cs32, &format!("{:x}", va)).is_err()
            {
                continue;
            }
            seen.insert(va);
            out.push((n.to_string(), va, sym));
        }

        if b.get("arch").and_then(|v| v.as_str()) == Some("x64") {
            let mut keyof: BTreeMap<String, String> = BTreeMap::new();
            if let Some(funcs) = b.get("functions").and_then(|v| v.as_object()) {
                for (k, v) in funcs {
                    if let Some(pdb) = v.as_array().and_then(|a| a.get(3)).and_then(|s| s.as_str()) {
                        keyof.insert(pdb.to_string(), k.clone());
                    }
                }
            }
            for &(n, sym) in PIPE_X64 {
                let row_opt = self
                    .by_sym
                    .get(sym)
                    .or_else(|| keyof.get(sym).and_then(|k| self.by_sym.get(k)))
                    .map(|&idx| &self.rows[idx]);
                let Some(row) = row_opt else {
                    continue;
                };
                if seen.contains(&row.va) {
                    continue;
                }
                if self.steal_len(&cs32, row.va).is_err()
                    || self.parse_hook(&cs32, &format!("{:x}", row.va)).is_err()
                {
                    continue;
                }
                seen.insert(row.va);
                out.push((n.to_string(), row.va, sym.to_string()));
            }
        }

        Ok(out)
    }
}

fn func_filter(pat: Option<&str>) -> Vec<String> {
    static ANON_NS_RE: OnceLock<Regex> = OnceLock::new();
    let Some(p_raw) = pat.filter(|s| !s.is_empty()) else {
        return Vec::new();
    };
    let p = func_pat(p_raw);
    if p.is_empty() {
        return Vec::new();
    }
    let rx = ANON_NS_RE.get_or_init(|| Regex::new(r"\?A0x[0-9a-fA-F]+@").unwrap());
    rx.split(&p)
        .filter(|x| !x.is_empty() && !x.chars().all(char::is_whitespace))
        .map(|s| s.to_string())
        .take(4)
        .collect()
}

pub struct TraceRunOut {
    pub rc: i32,
    pub log_text: String,
    pub asm_path: PathBuf,
    pub obj_path: PathBuf,
    pub cl_out: String,
}

pub fn build_cfg_with_opts(
    b: &Build,
    img: &C2Image,
    cs32: &Disassembler,
    hooks: &[HookSpec],
    maxn: Option<usize>,
    exit_all: bool,
    func: Option<&str>,
    ilpas: bool,
) -> Result<String, String> {
    let mut out = String::new();
    if let Some(m) = maxn {
        let _ = writeln!(out, "max {}", m);
    }
    let ff = func_filter(func);
    if !ff.is_empty() {
        let curfunc = b
            .get("globals")
            .and_then(|g| g.get("_CurFunc"))
            .and_then(|v| v.as_str())
            .unwrap_or("10d123ac");
        let _ = writeln!(out, "set curfunc {}", curfunc);
        for x in ff {
            let _ = writeln!(out, "func {}", x);
        }
    }
    if let Ok(ilmax) = std::env::var("C2TRACE_ILMAX") {
        if !ilmax.is_empty() {
            let n: i64 = ilmax.trim().parse().unwrap_or(0);
            let _ = writeln!(out, "ilmax {}", n);
        }
    }
    if ilpas {
        let val = b
            .get("dll")
            .and_then(|d| d.get("ilpas_off"))
            .and_then(|v| v.as_str())
            .unwrap_or("1c")
            .to_string();
        let _ = writeln!(out, "set ilpas {}", val);
    } else if let Ok(ilpas_env) = std::env::var("C2TRACE_ILPAS") {
        if !ilpas_env.is_empty() {
            let val = if ilpas_env == "1" {
                b.get("dll")
                    .and_then(|d| d.get("ilpas_off"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("1c")
                    .to_string()
            } else {
                ilpas_env
            };
            let _ = writeln!(out, "set ilpas {}", val);
        }
    }
    if let Ok(ilraw) = std::env::var("C2TRACE_ILRAW") {
        if !ilraw.is_empty() {
            if let Ok(v) = ilraw.trim().parse::<i64>() {
                let _ = writeln!(out, "set ilraw {:x}", v);
            }
        }
    }
    if let Ok(ilsymw) = std::env::var("C2TRACE_ILSYMW") {
        if !ilsymw.is_empty() {
            if let Ok(v) = ilsymw.trim().parse::<i64>() {
                let _ = writeln!(out, "set ilsymw {:x}", v);
            }
        }
    }
    if let Ok(ilnum) = std::env::var("C2TRACE_ILNUM") {
        if !ilnum.is_empty() {
            let val = if ilnum == "1" {
                b.get("dll")
                    .and_then(|d| d.get("ilnum_off"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("28")
                    .to_string()
            } else {
                ilnum
            };
            let _ = writeln!(out, "set ilnum {}", val);
        }
    }
    if let Some(tbl) = &b.table {
        let base_s = tbl.get("image_base").and_then(|v| v.as_str()).unwrap_or("");
        let _ = writeln!(out, "set base {}", base_s);
        let write_sorted = |out: &mut String, prefix: &str, key: &str| {
            if let Some(obj) = tbl.get(key).and_then(|v| v.as_object()) {
                let mut pairs: Vec<(&String, &Value)> = obj.iter().collect();
                pairs.sort_by(|a, b| a.0.cmp(b.0));
                for (k, v) in pairs {
                    let vs = match v {
                        Value::String(s) => s.clone(),
                        Value::Number(n) => n.to_string(),
                        Value::Bool(b) => b.to_string(),
                        _ => String::new(),
                    };
                    let _ = writeln!(out, "{} {} {}", prefix, k, vs);
                }
            }
        };
        write_sorted(&mut out, "set", "dll");
        write_sorted(&mut out, "op", "opnames");
        write_sorted(&mut out, "kind", "kinds");
    }

    for (k, h) in hooks.iter().enumerate() {
        let (n, ins) = img.steal_len(cs32, h.va)?;
        let do_exit = if h.entry && (exit_all || !h.x.is_empty()) {
            1
        } else {
            0
        };
        let _ = writeln!(out, "# {}", h.name);
        let _ = writeln!(out, "hook {} {:x} {} {}", k, h.va - img.base, n, do_exit);
        if ins.iter().any(|x| x.1 != 0) {
            for (sz, kind, cc, tgt) in ins {
                let _ = writeln!(out, "i {} {} {} {:x}", sz, kind, cc, tgt);
            }
        }
        for s in &h.e {
            let _ = writeln!(out, "e {}", s);
        }
        for s in &h.x {
            let _ = writeln!(out, "x {}", s);
        }
    }
    Ok(out)
}

pub fn build_cfg(
    b: &Build,
    img: &C2Image,
    cs32: &Disassembler,
    hooks: &[HookSpec],
    maxn: Option<usize>,
    exit_all: bool,
    func: Option<&str>,
) -> Result<String, String> {
    build_cfg_with_opts(b, img, cs32, hooks, maxn, exit_all, func, false)
}

#[allow(clippy::too_many_arguments)]
pub fn run_trace_inproc(
    c2_build: &str,
    src_path: &Path,
    out_dir: &Path,
    func_pat: Option<&str>,
    hooks: &[String],
    cl_args: &[String],
    ilpas: bool,
    maxn: Option<usize>,
    exit_all: bool,
) -> Result<TraceRunOut, String> {
    let root = repo_root().ok_or_else(|| "c2scope: cannot locate repo root".to_string())?;
    let b = Build::try_select(Some(c2_build))?;
    let tc_orig = toolchain_dir(&root, &b.name, false);
    let tc_trace = toolchain_dir(&root, &b.name, true);
    let orig_c2 = tcpath(&tc_orig, &["VC", "Bin", "c2.dll"]);
    let trace_c2 = tcpath(&tc_trace, &["VC", "Bin", "c2.dll"]);
    let trace_dll = tcpath(&tc_trace, &["VC", "Bin", "c2trace.dll"]);

    let b_orig = std::fs::read(&orig_c2).map_err(|e| format!("{}: {}", orig_c2.display(), e))?;
    let b_trace = std::fs::read(&trace_c2).map_err(|e| format!("{}: {}", trace_c2.display(), e))?;
    if b_orig == b_trace || !trace_dll.exists() {
        return Err(format!(
            "traced toolchain not installed for {}: uv run tools/c2trace.py install",
            b.name
        ));
    }

    std::fs::create_dir_all(out_dir).map_err(|e| format!("{}: {}", out_dir.display(), e))?;
    let cfg_path = out_dir.join("c2trace.cfg");
    let log_path = out_dir.join("c2trace.log");
    if log_path.exists() {
        let _ = std::fs::remove_file(&log_path);
    }

    let img = C2Image::load(&root, &b)?;
    let cs32 = Disassembler::new(false)?;
    let mut parsed_hooks = Vec::with_capacity(hooks.len());
    for h in hooks {
        parsed_hooks.push(img.parse_hook(&cs32, h)?);
    }
    let cfg_text = build_cfg_with_opts(
        &b,
        &img,
        &cs32,
        &parsed_hooks,
        maxn,
        exit_all,
        func_pat.filter(|s| !s.is_empty()),
        ilpas,
    )?;
    std::fs::write(&cfg_path, cfg_text.as_bytes())
        .map_err(|e| format!("{}: {}", cfg_path.display(), e))?;

    let src_abs = std::fs::canonicalize(src_path).unwrap_or_else(|_| src_path.to_path_buf());
    let src_abs_s = src_abs.to_string_lossy();
    let src_clean = src_abs_s.strip_prefix(r"\\?\").unwrap_or(&src_abs_s).to_string();
    let stem = src_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("src");
    let asm_path = out_dir.join(format!("{}.asm", stem));
    let obj_path = out_dir.join(format!("{}.obj", stem));

    let cl_exe = tcpath(&tc_trace, &["VC", "Bin", "cl.exe"]);
    let mut args: Vec<String> = Vec::new();
    if !cl_args.iter().any(|a| a.eq_ignore_ascii_case("/nologo") || a.eq_ignore_ascii_case("-nologo")) {
        args.push("/nologo".into());
    }
    if !cl_args.iter().any(|a| a == "/c" || a == "-c") {
        args.push("/c".into());
    }
    if !cl_args.iter().any(|a| matches!(a.as_str(), "/O1" | "/O2" | "/Ox" | "/Od" | "-O1" | "-O2" | "-Ox" | "-Od")) {
        args.push("/O2".into());
    }
    args.extend(cl_args.iter().cloned());
    if !args.iter().any(|a| a.starts_with("/Fd") || a.starts_with("-Fd")) {
        let pdb = out_dir.join(format!("{}.pdb", stem));
        args.push(format!("/Fd{}", pdb.display()));
    }
    args.push("/FAsc".into());
    args.push(format!("/Fa{}", asm_path.display()));
    args.push(format!("/Fo{}", obj_path.display()));
    args.push(src_clean);

    let mut env_pairs = setup_msvc_env(&root, &tc_trace, &b.name);
    let canon_str = |p: &Path| -> String {
        let c = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let s = c.to_string_lossy().into_owned();
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
    };
    env_pairs.push(("C2TRACE_CFG".into(), canon_str(&cfg_path)));
    env_pairs.push(("C2TRACE_LOG".into(), log_path.to_string_lossy().into_owned()));
    env_pairs.push(("C2TRACE_REMOTE".into(), "0".into()));

    // c2ltcg / c2inline --with (C2LTCG_WITH, agent P): the /GL compiles and the traced link instead of cl
    let ltcg_env = [env_pairs[env_pairs.len() - 3].clone(), env_pairs[env_pairs.len() - 2].clone()];
    let (rc, cl_out) = if let Some(r) = crate::ltcg::override_tool(&args, &ltcg_env) {
        r
    } else {
        let out_proc = Command::new(&cl_exe)
            .args(&args)
            .envs(env_pairs)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("{}: {}", cl_exe.display(), e))?;
        let rc = out_proc.status.code().unwrap_or(-1);
        let mut cl_out = String::from_utf8_lossy(&out_proc.stdout).into_owned();
        cl_out.push_str(&String::from_utf8_lossy(&out_proc.stderr));
        (rc, cl_out.replace("\r\n", "\n"))
    };

    if !log_path.is_file() {
        return Err(format!(
            "trace produced no log (rc={})\n{}",
            rc,
            cl_out.trim_end()
        ));
    }
    let raw_log = std::fs::read(&log_path).map_err(|e| format!("{}: {}", log_path.display(), e))?;
    let log_text = String::from_utf8_lossy(&raw_log)
        .replace("\r\n", "\n")
        .replace('\r', "\n");

    Ok(TraceRunOut {
        rc,
        log_text,
        asm_path,
        obj_path,
        cl_out,
    })
}

fn setup_msvc_env(root: &Path, tc_trace: &Path, build_name: &str) -> Vec<(String, String)> {
    let vcb = tcpath(tc_trace, &["VC", "Bin"]);
    let cur_path = std::env::var("PATH").unwrap_or_default();
    let vcb_abs = std::fs::canonicalize(&vcb).unwrap_or(vcb);
    let mut inc: Vec<PathBuf> = vec![
        root.join("src").join("include"),
        tcpath(tc_trace, &["VC", "INCLUDE"]),
    ];
    let sdk_inc = tcpath(tc_trace, &["SDK", "Include"]);
    if sdk_inc.join("um").is_dir() && !sdk_inc.join("windows.h").is_file() {
        for sub in ["shared", "um"] {
            let p = sdk_inc.join(sub);
            if p.is_dir() {
                inc.push(p);
            }
        }
    } else {
        inc.push(sdk_inc);
    }
    let mut lib: Vec<PathBuf> = vec![
        tcpath(tc_trace, &["VC", "LIB"]),
        tcpath(tc_trace, &["SDK", "Lib"]),
    ];

    if build_name.starts_with("17.00") {
        let f4_root = std::env::var_os("F4_MSVC_ROOT")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| root.parent().unwrap().parent().unwrap().join("vs2012"));
        if f4_root.is_dir() {
            let vs = f4_root
                .join("Program Files")
                .join("Microsoft Visual Studio 11.0")
                .join("VC");
            let kits = f4_root.join("Windows Kits").join("8.0");
            for p in [
                vs.join("include"),
                kits.join("Include").join("shared"),
                kits.join("Include").join("um"),
            ] {
                if p.exists() {
                    inc.push(p);
                }
            }
            for p in [
                vs.join("lib").join("amd64"),
                kits.join("Lib").join("win8").join("um").join("x64"),
            ] {
                if p.exists() {
                    lib.push(p);
                }
            }
        }
    }

    let join_canon = |paths: Vec<PathBuf>| -> String {
        paths
            .into_iter()
            .map(|p| {
                let c = std::fs::canonicalize(&p).unwrap_or(p);
                let s = c.to_string_lossy().into_owned();
                s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
            })
            .collect::<Vec<_>>()
            .join(";")
    };

    let vcb_s = vcb_abs.to_string_lossy().into_owned();
    let vcb_s = vcb_s.strip_prefix(r"\\?\").unwrap_or(&vcb_s).to_string();
    let path_val = if cur_path.is_empty() {
        vcb_s
    } else {
        format!("{};{}", vcb_s, cur_path)
    };
    vec![
        ("PATH".to_string(), path_val),
        ("INCLUDE".to_string(), join_canon(inc)),
        ("LIB".to_string(), join_canon(lib)),
    ]
}

pub fn run_cmd(argv: &[String]) -> i32 {
    let mut src_path: Option<String> = None;
    let mut c2_sel: Option<String> = None;
    let mut out_dir: Option<String> = None;
    let mut func_pat: Option<String> = None;
    let mut maxn: Option<usize> = None;
    let mut exit_all = false;
    let mut hook_specs: Vec<String> = Vec::new();
    let mut json_meta: Option<String> = None;
    let mut no_compile = false;
    let mut compile_only = false;
    let mut cl_args: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < argv.len() {
        let a = argv[i].as_str();
        if a == "--" {
            cl_args.extend(argv[i + 1..].iter().cloned());
            break;
        }
        let mut next_val = || {
            i += 1;
            argv.get(i)
                .cloned()
                .unwrap_or_else(|| die(&format!("c2scope trace run: {} needs a value", a)))
        };
        match a {
            "--c2" => c2_sel = Some(next_val()),
            "--out-dir" => out_dir = Some(next_val()),
            "--func" => func_pat = Some(next_val()),
            "--max" => {
                let s = next_val();
                maxn = Some(s.parse().unwrap_or_else(|_| die("bad --max")));
            }
            "--exit-all" => exit_all = true,
            "--hook" => hook_specs.push(next_val()),
            "--json-meta" => json_meta = Some(next_val()),
            "--no-compile" => no_compile = true,
            "--compile-only" => compile_only = true,
            _ if a.starts_with('-') => die(&format!("c2scope trace run: unknown option {}", a)),
            _ => {
                if src_path.is_none() {
                    src_path = Some(a.to_string());
                } else {
                    die(&format!("c2scope trace run: unexpected argument {}", a));
                }
            }
        }
        i += 1;
    }

    let Some(src) = src_path else {
        die("usage: c2scope trace run SRC --c2 BUILD --out-dir DIR [--func F] [--max N] [--exit-all] [--hook SPEC ...] [--json-meta PATH] [--no-compile | --compile-only] -- [CL_ARGS...]");
    };
    let Some(odir) = out_dir else {
        die("c2scope trace run: --out-dir DIR is required");
    };
    let root = repo_root().unwrap_or_else(|| die("c2scope: cannot locate repo root"));
    let b = Build::select(c2_sel.as_deref());
    let tc_orig = toolchain_dir(&root, &b.name, false);
    let tc_trace = toolchain_dir(&root, &b.name, true);
    let orig_c2 = tcpath(&tc_orig, &["VC", "Bin", "c2.dll"]);
    let trace_c2 = tcpath(&tc_trace, &["VC", "Bin", "c2.dll"]);
    let trace_dll = tcpath(&tc_trace, &["VC", "Bin", "c2trace.dll"]);

    if !no_compile {
        let b_orig = std::fs::read(&orig_c2).unwrap_or_else(|e| die(&format!("{}: {}", orig_c2.display(), e)));
        let b_trace = std::fs::read(&trace_c2).unwrap_or_else(|e| die(&format!("{}: {}", trace_c2.display(), e)));
        if b_orig == b_trace || !trace_dll.exists() {
            die("traced toolchain not installed: uv run tools/c2trace.py install");
        }
    }

    let od = Path::new(&odir);
    if let Err(e) = std::fs::create_dir_all(od) {
        die(&format!("{}: {}", od.display(), e));
    }
    let cfg_path = od.join("c2trace.cfg");
    let log_path = od.join("c2trace.log");

    let mut base_va = 0u64;
    let mut parsed_hooks: Vec<HookSpec> = Vec::new();
    if !compile_only {
        let img = C2Image::load(&root, &b).unwrap_or_else(|e| die(&e));
        base_va = img.base;
        let cs32 = Disassembler::new(false).unwrap_or_else(|e| die(&e));
        parsed_hooks.reserve(hook_specs.len());
        for h in &hook_specs {
            parsed_hooks.push(img.parse_hook(&cs32, h).unwrap_or_else(|e| die(&e)));
        }

        let func_effective = match func_pat {
            Some(f) => {
                if f.is_empty() {
                    None
                } else {
                    Some(f)
                }
            }
            None => std::env::var("C2TRACE_FUNC").ok().filter(|s| !s.is_empty()),
        };

        let cfg_text = build_cfg(
            &b,
            &img,
            &cs32,
            &parsed_hooks,
            maxn,
            exit_all,
            func_effective.as_deref(),
        )
        .unwrap_or_else(|e| die(&e));
        std::fs::write(&cfg_path, &cfg_text).unwrap_or_else(|e| die(&format!("{}: {}", cfg_path.display(), e)));
    }

    let src_p = Path::new(&src);
    let src_abs = std::fs::canonicalize(src_p).unwrap_or_else(|_| src_p.to_path_buf());
    let src_abs_s = src_abs.to_string_lossy();
    let src_clean = src_abs_s.strip_prefix(r"\\?\").unwrap_or(&src_abs_s).to_string();
    let stem = src_p
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("src");
    let asm_path = od.join(format!("{}.asm", stem));
    let obj_path = od.join(format!("{}.obj", stem));

    let mut rc = 0i32;
    let mut out_text = String::new();

    if !no_compile {
        if log_path.exists() {
            let _ = std::fs::remove_file(&log_path);
        }
        let cl_exe = tcpath(&tc_trace, &["VC", "Bin", "cl.exe"]);
        let mut args: Vec<String> = vec!["/nologo".into(), "/c".into(), "/O2".into()];
        args.extend(cl_args);
        if !args.iter().any(|a| a.starts_with("/Fd") || a.starts_with("-Fd")) {
            let pdb = od.join(format!("{}.pdb", stem));
            args.push(format!("/Fd{}", pdb.display()));
        }
        args.push("/FAsc".into());
        args.push(format!("/Fa{}", asm_path.display()));
        args.push(format!("/Fo{}", obj_path.display()));
        args.push(src_clean);

        let mut env_pairs = setup_msvc_env(&root, &tc_trace, &b.name);
        let canon_str = |p: &Path| -> String {
            let c = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
            let s = c.to_string_lossy().into_owned();
            s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
        };
        env_pairs.push(("C2TRACE_CFG".into(), canon_str(&cfg_path)));
        env_pairs.push(("C2TRACE_LOG".into(), log_path.to_string_lossy().into_owned()));

        let out_tmp = od.join(".cl_out.tmp");
        let file = std::fs::File::create(&out_tmp).unwrap_or_else(|e| die(&format!("{}", e)));
        let file_err = file.try_clone().unwrap();

        let mut cmd = Command::new(&cl_exe);
        cmd.args(&args)
            .envs(env_pairs)
            .stdin(Stdio::null())
            .stdout(Stdio::from(file))
            .stderr(Stdio::from(file_err));
        let status = cmd.status().unwrap_or_else(|e| die(&format!("{}: {}", cl_exe.display(), e)));
        rc = status.code().unwrap_or(-1);
        let raw_out = std::fs::read(&out_tmp).unwrap_or_default();
        let _ = std::fs::remove_file(&out_tmp);
        out_text = raw_out.iter().map(|&b| b as char).collect::<String>().replace("\r\n", "\n");
    }

    let hooks_json: Vec<Value> = parsed_hooks
        .iter()
        .map(|h| {
            let mut fn_obj = serde_json::Map::new();
            fn_obj.insert("va".into(), json!(h.fn_row.va));
            fn_obj.insert("size".into(), json!(h.fn_row.size));
            fn_obj.insert("symbol".into(), json!(h.fn_row.symbol));
            fn_obj.insert("flags".into(), json!(h.fn_row.flags));
            if let Some(pdb) = &h.fn_row.pdb {
                fn_obj.insert("pdb".into(), json!(pdb));
            }
            json!({
                "va": h.va,
                "name": h.name,
                "entry": h.entry,
                "fn": Value::Object(fn_obj),
                "e": h.e,
                "x": h.x,
            })
        })
        .collect();
    let meta = json!({
        "base": base_va,
        "rc": rc,
        "out": out_text,
        "hooks": hooks_json,
        "cfg_path": cfg_path.to_string_lossy(),
        "log_path": log_path.to_string_lossy(),
        "asm_path": asm_path.to_string_lossy(),
        "obj_path": obj_path.to_string_lossy(),
    });
    if let Some(jm) = json_meta {
        std::fs::write(&jm, serde_json::to_string(&meta).unwrap())
            .unwrap_or_else(|e| die(&format!("{}: {}", jm, e)));
    }
    0
}
