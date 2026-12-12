//! il2c.trace_il (tools/il2c.py): the function's IL at Lower's entry from one traced compile. Owned by agent E's
//! il2c crate; lift2il's `check` and il2c both call it.

use regex::Regex;

/// icount.resolve(img, ["Lower"]): Lower's VA when exactly one c2 symbol `[@_?]Lower@..` names it.
fn resolve_lower(c: &trace::driver::Ctx, img: &c2core::image::Image) -> Option<u64> {
    let pat = Regex::new(r"^[@_?]Lower@").unwrap();
    let mut vas: Vec<u64> = img.by_sym.iter().filter(|(k, _)| pat.is_match(k)).map(|(_, &i)| img.rows[i].va).collect();
    vas.sort();
    vas.dedup();
    if vas.len() != 1 {
        return None;
    }
    let _ = trace::driver::steal_len(c, img, vas[0]);
    Some(vas[0])
}

/// What importing icount / tsweep / rwsweep / helpersweep prints on a partly ported build (c2build.Unported's note
/// for the 'regs' and 'scratch' hooks, once per process).
pub fn import_notes() {
    let b = c2core::Build::select(None);
    if b.table.as_ref().and_then(|t| t.get("partial")).and_then(|v| v.as_bool()).unwrap_or(false) {
        let _ = c2core::c2build::hooks(&b, "regs", true);
        let _ = c2core::c2build::hooks(&b, "scratch", true);
    }
}

/// il2c.trace_il(src, func, cl, keep): the IL lines of `func` at Lower's entry; Err = il2c.Unsupported's message.
pub fn trace_il(src: &str, func: &str, cl: &[String], keep: Option<&str>) -> Result<Vec<String>, String> {
    import_notes();
    let c = trace::driver::Ctx::new();
    let img = c2core::image::Image::open("c2", &c.b);
    let mut va: Option<u64> = None;
    let lower = c.b.get("frontend").and_then(|f| f.get("lower")).and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(String::from);
    if let Some(lw) = lower {
        let row = c.b.get("functions").and_then(|f| f.get(&lw)).and_then(|r| r.as_array()).cloned();
        if let Some(row) = row.filter(|r| r.len() > 3) {
            let sym = row[3].as_str().unwrap_or("").to_string();
            va = img.by_sym.get(&sym).map(|&i| img.rows[i].va);
        }
    }
    if va.is_none() {
        va = resolve_lower(&c, &img);
    }
    let Some(va) = va else { return Err("Lower is not hookable on this build".into()) };
    let spec0 = c2core::c2build::hook_spec(&c.b, "il_spec", trace::c2il::SPEC14);
    let spec = format!("{}{}", spec0, if c.x64() && spec0.ends_with('%') { "+" } else { "" });
    let t = trace::driver::run_trace(&c, src, &[format!("{:x}{}", va, spec)], cl, None, keep, false, true, Some(func), None);
    let got = trace::c2il::parse(&t.text, &t.hooks, func);
    let base = |n: &str| -> String {
        n.trim_matches('"').trim_start_matches(['?', '_']).split('@').next().unwrap_or("").to_string()
    };
    if let Some(g) = got.iter().find(|g| g.2.trim_matches('"') == func || base(&g.2) == func).or(got.first()) {
        return Ok(g.1.clone());
    }
    Err(format!("function not seen at Lower (rc {})", t.rc))
}
