//! ncolsim.py's trace-free commands on the IL's inputs: ilprio, ilprio+live, ilsim (il_state, cmd_ilprio, cmd_ilsim).
//! ilmodel* / ilfull* (il_model_state): ilmodel.rs.

use crate::data::{Cand, Rec, State};
use crate::il::{self, Inputs, Key, Life};
use crate::model::{cmd_replay, cmd_sim, prio};

/// ncolsim._ilcand: a traced candidate's IL lifetime, by its SYM, else by name.
pub fn ilcand<'a>(x: &'a Inputs, c: &Cand) -> Option<&'a Life> {
    if let Some(y) = c.sym.and_then(|s| x.get(&Key::Int(s))) {
        return Some(y);
    }
    x.cands.iter().find(|(_, y)| y.name.as_deref() == Some(c.name.as_str())).map(|(_, y)| y)
}

/// il_state's record keys from `use` (partlive, defsplit, swlive, zoneswitch: il_inputs' options on the copy)
pub fn opts_of(use_: &[&str]) -> il::Opts {
    il::Opts { partlive: use_.contains(&"partlive"), defsplit: use_.contains(&"defsplit"), swlive: use_.contains(&"swlive"),
               zoneswitch: use_.contains(&"zoneswitch") }
}

/// ncolsim.il_state(f, use) for use within apps, ranges, live, depth, blk: (the new candidates, the new state).
pub fn il_state(f: &Rec, use_: &[&str]) -> (Vec<Cand>, State) {
    let x = il::il_inputs_opt(f.il.as_ref().unwrap(), &opts_of(use_)).unwrap_or_else(|_| crate::die("IndexError: list index out of range"));
    let mut st = f.st().clone();
    let has = |k: &str| use_.contains(&k);
    if has("blk") {
        st.blk = x.blk.clone();
        st.ntup = x.ntup;
    }
    if has("live") {
        st.live = x.live.clone();
        st.maxlive = x.maxlive;
    }
    if has("depth") {
        for (b, d) in x.depth.iter().enumerate() {
            if b * 13 + 11 < st.info.len() {
                st.info[b * 13 + 11] = *d;
            }
        }
    }
    let mut cands = f.cands.clone().unwrap_or_else(|| crate::die("KeyError: 'cands'"));
    for c in cands.iter_mut() {
        let Some(y) = ilcand(&x, c) else { continue };
        if y.ranges.is_empty() {
            continue;
        }
        if has("apps") {
            c.apps = y.apps.clone();
            c.apps_json = y.apps.clone();
        }
        if has("ranges") {
            c.ranges = y.ranges.clone();
            c.ranges_tup = true;
            c.first = y.first;
            c.last = y.last;
        }
    }
    (cands, st)
}

pub const IL_USE: [&str; 4] = ["apps", "ranges", "depth", "blk"];

fn usable(f: &Rec) -> bool {
    f.il.is_some() && f.state.is_some()
}

/// cmd_ilsim: replay and sim on the IL's inputs
pub fn cmd_ilsim(fns: &[Rec], show: usize, out: &mut String) -> i32 {
    let mut gs: Vec<Rec> = fns.iter().map(|f| {
        if usable(f) {
            let (c, s) = il_state(f, &IL_USE);
            f.clone_for_sim(Some(c), Some(s))
        } else {
            f.clone_for_sim(None, None)
        }
    }).collect();
    out.push_str(&format!("on the IL's inputs ({}):\n", IL_USE.join("+")));
    cmd_replay(&mut gs, show, out);
    cmd_sim(&mut gs, show, out);
    0
}

/// cmd_ilprio: the priorities from the IL's inputs against the traced ones
pub fn cmd_ilprio(fns: &[Rec], live: bool, out: &mut String) -> i32 {
    let mut use_: Vec<&str> = IL_USE.to_vec();
    if live {
        use_.push("live");
    }
    let (mut n, mut ok, mut ok0) = (0, 0, 0);
    for f in fns {
        if !usable(f) {
            continue;
        }
        let (gc, gs) = il_state(f, &use_);
        for (c0, c) in f.cands.as_ref().unwrap().iter().zip(gc.iter()) {
            let (p0, p) = (prio(c0, f.state.as_ref()), prio(c, Some(&gs)));
            let (Some(p0), Some(tp)) = (p0, c0.prio) else { continue };
            let tp = if tp & 0x80000000 != 0 { tp - (1 << 32) } else { tp };
            n += 1;
            ok0 += (p0 == tp) as i64;
            ok += (p == Some(tp)) as i64;
        }
    }
    out.push_str(&format!("ilprio: {} of {} priorities as traced from the IL's inputs ({}); {} from the traced inputs\n", ok, n,
                          use_.join("+"), ok0));
    0
}
