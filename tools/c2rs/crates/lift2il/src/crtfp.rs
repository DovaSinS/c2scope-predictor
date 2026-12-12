//! crtfp.match (tools/crtfp.py): which CRT x87 math helper (`__CIsqrt` ..) a function is, by fingerprint
//! (tools/crtfp.json) or by the import an import thunk jumps through. `build` (links test exes) is not ported.

use crate::image::Image;
use regex::Regex;
use std::sync::OnceLock;

const FUNCS: &[(&str, i64)] = &[("sqrt", 1), ("exp", 1), ("log", 1), ("log10", 1), ("sin", 1), ("cos", 1), ("tan", 1),
    ("asin", 1), ("acos", 1), ("atan", 1), ("sinh", 1), ("cosh", 1), ("tanh", 1), ("pow", 2), ("atan2", 2), ("fmod", 2)];

fn re(p: &str) -> Regex {
    Regex::new(p).unwrap()
}

fn canon(img: &Image, va: i64, n: usize) -> Vec<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = R.get_or_init(|| re(r"0x[0-9a-f]{4,}"));
    img.insns(va, 160).iter().take(n).map(|i| r.replace_all(&format!("{} {}", i.mnemonic, i.op_str), "A").into_owned())
        .collect()
}

fn callees(img: &Image, va: i64) -> Option<Vec<i64>> {
    let mut out = vec![];
    for i in img.insns(va, 40).iter().take(6) {
        if i.mnemonic == "call" && i.op_str.starts_with("0x") {
            // int(op_str, 16): a ValueError (caught by match's `except`) when it is not one number
            out.push(i64::from_str_radix(&i.op_str[2..], 16).ok()?);
        }
    }
    Some(out)
}

/// (db name -> (stub, cores, args)) from tools/crtfp.json, in file order.
type Db = Vec<Vec<(String, Vec<String>, Vec<Vec<String>>, i64)>>;

fn db() -> &'static Db {
    static D: OnceLock<Db> = OnceLock::new();
    D.get_or_init(|| {
        let p = c2core::repo_root().map(|r| r.join("tools").join("crtfp.json"));
        let Some(t) = p.and_then(|p| std::fs::read_to_string(p).ok()) else { return vec![] };
        let Ok(j) = trace::pyjson::parse(&t) else { return vec![] };
        let mut out = vec![];
        if let trace::pyjson::J::Obj(m) = &j {
            for crt in m.values() {
                let mut v = vec![];
                if let trace::pyjson::J::Obj(e) = crt {
                    for (name, x) in e {
                        let strs = |y: Option<&trace::pyjson::J>| -> Vec<String> {
                            y.map(|l| l.list().iter().filter_map(|s| s.as_str().map(String::from)).collect()).unwrap_or_default()
                        };
                        let stub = strs(x.get("stub"));
                        let cores = x.get("cores").map(|l| l.list().iter().map(|c| strs(Some(c))).collect()).unwrap_or_default();
                        v.push((name.clone(), stub, cores, x.get("args").and_then(|a| a.as_i64()).unwrap_or(0)));
                    }
                }
                out.push(v);
            }
        }
        out
    })
}

fn import_thunk(img: &Image, va: i64) -> Option<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = R.get_or_init(|| re(r"^dword ptr \[(0x[0-9a-f]+)\]$"));
    let ins = img.insns(va, 8);
    let i = ins.first()?;
    let m = r.captures(&i.op_str);
    if i.mnemonic != "jmp" || m.is_none() {
        return None;
    }
    let slot = i64::from_str_radix(&m.unwrap()[1][2..], 16).ok()?;
    img.iat(slot).map(String::from)
}

/// crtfp.match: (name, args) of the CRT math helper at va, or None.
pub fn match_(img: &Image, va: i64) -> Option<(String, i64)> {
    if let Some(imp) = import_thunk(img, va) {
        let f = imp.strip_prefix("_CI")?;
        return FUNCS.iter().find(|x| x.0 == f).map(|x| (f.to_string(), x.1));
    }
    let stub = canon(img, va, 6);
    let cores: Vec<Vec<String>> = callees(img, va)?.into_iter().map(|c| canon(img, c, 14)).collect();
    for crt in db() {
        for (name, s, c, args) in crt {
            if &stub == s && &cores == c {
                return Some((name.clone(), *args));
            }
        }
    }
    None
}
