//! `c2scope il2c_od`: the parity driver (il2c_od.py has no CLI but its selfcheck `__main__`).
//!
//!   c2scope il2c_od FUNC [ARGS..] < BODY      one pass on stdin's body: the result, then `## extra JSON` and
//!                                             `## globals JSON` (od_fold DEEP.., od_frame SIZE VA, ternaries DEEP..)
//!   c2scope il2c_od --batch CASES.jsonl       one JSON line per case ({"f", "body", "deep", "size", "va", "which"});
//!                                             the module globals persist from case to case, as in one Python process
//!   c2scope il2c_od selfcheck SRC [ONLY]      il2c_od.py SRC [ONLY] (stops at the x86 compile: not ported)
//!
//! tests/il2c_od_rs_diff.py has the Python twin of this driver.

use crate::*;
use serde_json::{json, Value};
use std::io::Read;

fn lines_of(b: &str) -> Vec<String> {
    b.split('\n').map(|s| s.to_string()).collect()
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default()
}

/// (out, extra) of one case; Err = the Python exception's text ("ValueError: ..").
fn call(f: &str, body: &str, a: &Value) -> Result<(Value, Value), String> {
    let s = |x: String| Ok((json!(x), Value::Null));
    let per_line = |g: &dyn Fn(&str) -> String| -> Result<(Value, Value), String> {
        Ok((json!(body.split('\n').map(g).collect::<Vec<_>>().join("\n")), Value::Null))
    };
    match f {
        "od_fold" => s(od_fold(body, &strs(&a["deep"]))?),
        "od_struct_copies" => s(od_struct_copies(body)),
        "od_clean" => s(od_clean(body)),
        "od_inline_calls" => s(od_inline_calls(body)),
        "od_switch" => s(od_switch(body)),
        "od_return_merge" => s(od_return_merge(body)),
        "od_unelse" => s(od_unelse(body)),
        "od_short_circuit" => s(od_short_circuit(body)),
        "od_goto_else" => s(od_goto_else(body)),
        "od_loops" => s(od_loops(body)),
        "od_parens" => s(od_parens(body)),
        "od_postinc" => s(od_postinc(body)?),
        "this_home" => {
            let (b, h) = this_home(body);
            Ok((json!(b), json!(h)))
        }
        "od_frame" => {
            let (t, b) = od_frame(body, a["size"].as_i64().unwrap_or(0), a["va"].as_i64().unwrap_or(0));
            Ok((json!(b), json!(t)))
        }
        "rename_webs" => s(rename_webs(lines_of(body)).join("\n")),
        "split_webs" => s(split_webs(lines_of(body))?.join("\n")),
        "drop_dead_defs" => s(drop_dead_defs(lines_of(body)).join("\n")),
        "chain_consts" => s(chain_consts(lines_of(body)).join("\n")),
        "ternaries" => s(ternaries(lines_of(body), &strs(&a["deep"]).into_iter().collect()).join("\n")),
        "minparens" => per_line(&|l| minparens(l)),
        "negate" => per_line(&|l| negate(l)),
        "fix_line" => per_line(&|l| fix_line(l)),
        "clear" => {
            let w = strs(&a["which"]);
            let all = w.is_empty();
            let has = |n: &str| all || w.iter().any(|x| x == n);
            if has("SDECLS") { SDECLS.lock().unwrap().clear(); }
            if has("DELS") { DELS.lock().unwrap().clear(); }
            if has("SWTEMPS") { SWTEMPS.lock().unwrap().clear(); }
            if has("BITFIELDS") { BITFIELDS.lock().unwrap().clear(); }
            if has("POSTINC") { POSTINC.lock().unwrap().clear(); }
            if has("KCONST") { KCONST.lock().unwrap().clear(); }
            if w.iter().any(|x| x == "WEBS") { WEBS.lock().unwrap().clear(); }
            Ok((Value::Null, Value::Null))
        }
        _ => Err(format!("KeyError: unknown pass {:?}", f)),
    }
}

/// The module globals, sorted where Python's are sets (WEBS in its dict order).
pub fn globals_json() -> Value {
    json!({
        "WEBS": WEBS.lock().unwrap().iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(),
        "SDECLS": SDECLS.lock().unwrap().iter().collect::<Vec<_>>(),
        "DELS": DELS.lock().unwrap().iter().collect::<Vec<_>>(),
        "SWTEMPS": SWTEMPS.lock().unwrap().iter().collect::<Vec<_>>(),
        "BITFIELDS": BITFIELDS.lock().unwrap().iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(),
        "POSTINC": POSTINC.lock().unwrap().iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(),
        "KCONST": KCONST.lock().unwrap().iter().collect::<Vec<_>>(),
    })
}

fn one(f: &str, body: &str, a: &Value) -> Value {
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| call(f, body, a)));
    let (out, extra, err) = match r {
        Ok(Ok((o, x))) => (o, x, Value::Null),
        Ok(Err(e)) => (Value::Null, Value::Null, json!(e.split(':').next().unwrap_or("").to_string())),
        Err(_) => (Value::Null, Value::Null, json!("PANIC")),
    };
    json!({"out": out, "extra": extra, "err": err, "g": globals_json()})
}

pub fn run(argv: Vec<String>) -> i32 {
    let usage = "usage: c2scope il2c_od FUNC [ARGS..] < BODY | --batch CASES.jsonl | selfcheck SRC [ONLY]";
    let Some(f) = argv.first() else {
        eprintln!("{}", usage);
        return 2;
    };
    if f == "--batch" {
        let Some(p) = argv.get(1) else {
            eprintln!("{}", usage);
            return 2;
        };
        let text = match std::fs::read_to_string(p) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("il2c_od: {}: {}", p, e);
                return 1;
            }
        };
        std::panic::set_hook(Box::new(|_| {}));
        let mut out = String::new();
        for l in text.lines().filter(|l| !l.trim().is_empty()) {
            let c: Value = serde_json::from_str(l).expect("bad case line");
            let r = one(c["f"].as_str().unwrap_or(""), c["body"].as_str().unwrap_or(""), &c);
            out.push_str(&r.to_string());
            out.push('\n');
        }
        print!("{}", out);
        return 0;
    }
    if f == "selfcheck" {
        let Some(src) = argv.get(1) else {
            eprintln!("{}", usage);
            return 2;
        };
        let only: Vec<String> = argv.get(2).cloned().into_iter().collect();
        return match selfcheck(src, "/Od /Ob1 /MD /Gy /TP /EHsc", &only) {
            Ok(rows) => {
                for (k, v) in rows {
                    println!("{} {}", k, v);
                }
                0
            }
            Err(e) => {
                eprintln!("{}", e);
                1
            }
        };
    }
    let mut body = String::new();
    std::io::stdin().read_to_string(&mut body).ok();
    let a = json!({"deep": argv[1..].to_vec(),
                   "size": argv.get(1).and_then(|x| x.parse::<i64>().ok()),
                   "va": argv.get(2).and_then(|x| c2core::bincmd::py_int0(x))});
    let r = one(f, &body, &a);
    if let Some(o) = r["out"].as_str() {
        println!("{}", o);
    }
    println!("## extra {}", r["extra"]);
    println!("## err {}", r["err"]);
    println!("## globals {}", r["g"]);
    if r["err"].is_null() { 0 } else { 1 }
}
