//! `c2sched17.py --export`: the log parsed as tools/c2sched17.py's parse() dicts (Python's key order), each issued
//! node with its K8 decoder class (and on Atom its port and throughput) from c2.dll, written as json.dump does.

use crate::sched17_dag::{atom_port, atom_throughput, k8_decoder, parse as parse17, sel_tuple};
use std::collections::HashMap;
use trace::pyjson::J;

const FN: i64 = 0;
const REGION: i64 = 1;
const SEL: i64 = 2;
const READY: i64 = 3;
const GRAPH: i64 = 4;
const NODE: i64 = 5;
const PASI: i64 = 6;
const MEMB: i64 = 7;
const KILL: i64 = 8;

fn hx(x: &str) -> Result<i64, String> {
    trace::py_hex(x).ok_or_else(|| format!("ValueError: invalid literal for int() with base 16: '{}'", x))
}

fn hq(x: &str) -> Result<Option<i64>, String> {
    if x == "?" || x.is_empty() { Ok(None) } else { hx(x).map(Some) }
}

fn words(t: &str) -> Result<Vec<i64>, String> {
    t.trim_matches(|c| c == '[' || c == ']').split_whitespace().map(hx).collect()
}

fn kinds(t: &str) -> Result<Vec<i64>, String> {
    if !t.starts_with('[') {
        return Ok(vec![]);
    }
    Ok(words(t)?.into_iter().map(|w| w & 0xff).step_by(2).collect())
}

fn leafwords(t: &str) -> Result<J, String> {
    if !t.starts_with('[') {
        return Ok(J::List(vec![]));
    }
    let x = words(t)?;
    Ok(J::List((0..x.len().saturating_sub(1)).step_by(2).map(|k| J::List(vec![J::Int(x[k] & 0xff), J::Int(x[k + 1])])).collect()))
}

fn pairs(t: &str) -> Result<Vec<Vec<i64>>, String> {
    let x = if t.starts_with('[') { words(t)? } else { vec![] };
    Ok((0..x.len().saturating_sub(1)).step_by(2).map(|k| vec![x[k], x[k + 1]]).collect())
}

fn jl(v: &[i64]) -> J {
    J::List(v.iter().map(|&x| J::Int(x)).collect())
}

fn jpairs(v: &[Vec<i64>]) -> J {
    J::List(v.iter().map(|p| jl(p)).collect())
}

fn jo(v: Option<i64>) -> J {
    v.map_or(J::Null, J::Int)
}

/// parse(text) -> the functions list (J).
pub fn parse_j(text: &str) -> Result<Vec<J>, String> {
    let mut fns: Vec<J> = vec![];
    let mut cur: HashMap<i64, usize> = HashMap::new(); // thread -> index into fns
    let mut reg: HashMap<i64, (usize, usize)> = HashMap::new(); // thread -> (fn, region)
    let mut graph: HashMap<i64, J> = HashMap::new();
    let mut lastnode: HashMap<i64, J> = HashMap::new(); // a node dict, appended to the graph's nodes on completion
    let mut stack: HashMap<i64, Vec<(i64, i64, i64)>> = HashMap::new();
    let mut th: i64 = 0;
    // a node dict stays shared with the graph's list in Python: keep it here and write it back
    fn sync(graph: &mut HashMap<i64, J>, th: i64, node: &J) {
        if let Some(g) = graph.get_mut(&th) {
            if let Some(J::List(l)) = g.get_mut("nodes") {
                if let Some(last) = l.last_mut() {
                    *last = node.clone();
                }
            }
        }
    }
    for ln in text.lines() {
        if let Some(r) = ln.strip_prefix("# thread ") {
            th = r.split_whitespace().next().unwrap_or("0").parse().map_err(|_| format!("bad line {:?}", ln))?;
            continue;
        }
        if ln.starts_with("T ") && lastnode.contains_key(&th) {
            let f: Vec<&str> = ln.splitn(3, char::is_whitespace).filter(|s| !s.is_empty()).collect();
            let node = lastnode.get_mut(&th).unwrap();
            if f.get(1) == Some(&"I") {
                node.set("il", J::Str(ln[2..].to_string()));
            } else if f.get(1) == Some(&"L") {
                node.set("il", J::Str("L".into()));
            }
            let n = node.clone();
            sync(&mut graph, th, &n);
            continue;
        }
        if ln.starts_with("X ") && ln.contains('|') {
            let (head, rest) = ln.split_once('|').unwrap();
            let kind: i64 = head.split_whitespace().nth(3).and_then(|x| x.parse().ok()).ok_or("bad X line")?;
            if (kind == PASI || kind == MEMB) && stack.get(&th).map_or(false, |s| !s.is_empty()) {
                let (k2, a, b) = stack.get_mut(&th).unwrap().pop().unwrap();
                if let Some(g) = graph.get_mut(&th) {
                    if k2 == kind {
                        let v = hx(trace::split(rest).first().map(|s| s.as_str()).unwrap_or(""))?;
                        g.get_mut(if kind == PASI { "pas" } else { "memb" }).unwrap().list_mut().push(jl(&[a, b, v]));
                    }
                }
            }
            continue;
        }
        if !ln.starts_with("E ") || !ln.contains('|') {
            continue;
        }
        lastnode.remove(&th);
        let (head, rest) = ln.split_once('|').unwrap();
        let kind: i64 = head.split_whitespace().nth(3).and_then(|x| x.parse().ok()).ok_or("bad E line")?;
        let v = trace::split(rest);
        let g = |k: usize| v.get(k).map(|s| s.as_str()).unwrap_or("");
        if kind == PASI || kind == MEMB {
            stack.entry(th).or_default().push((kind, hx(g(0))?, hx(g(1))?));
            continue;
        }
        if kind == KILL && graph.contains_key(&th) {
            let (lo, hi) = (pairs(g(1))?, pairs(g(2))?);
            let mut regs = vec![];
            for (l, h) in lo.iter().zip(hi.iter()) {
                let (b, w, w2) = (l[0], l[1] as u64, h[1] as u64);
                for i in 0..64 {
                    if ((w | (w2 << 32)) >> i) & 1 != 0 {
                        regs.push(b + i);
                    }
                }
            }
            let gr = graph.get_mut(&th).unwrap();
            gr.get_mut("kill").unwrap().list_mut().push(J::List(vec![J::Int(hx(g(0))? & 0xffff), jl(&regs)]));
            continue;
        }
        if kind == GRAPH {
            let mut gr = J::obj();
            gr.set("start", J::Int(hx(g(0))?));
            gr.set("tail", J::Int(hx(g(1))?));
            for k in ["nodes", "pas", "memb", "kill"] {
                gr.set(k, J::List(vec![]));
            }
            graph.insert(th, gr);
            continue;
        }
        if kind == NODE && graph.contains_key(&th) {
            let kd = hx(g(1))?;
            let mut n = J::obj();
            n.set("opc", J::Int(hx(g(0))?));
            n.set("kind", J::Int(kd & 0xff));
            n.set("tflags", J::Int(kd >> 8 & 0xff));
            n.set("cc", J::Int(kd >> 24 & 0x1f));
            n.set("type", J::Int(hx(g(2))? & 0xffff));
            n.set("node", J::Int(hx(g(3))?));
            n.set("lex", J::Int(hx(g(4))? & 0xffff));
            n.set("src", leafwords(g(5))?);
            n.set("dst", leafwords(g(6))?);
            n.set("il", J::Null);
            if v.len() > 9 {
                n.set("src2", jpairs(&pairs(g(8))?));
                n.set("dst2", jpairs(&pairs(g(9))?));
                let mut symw = vec![];
                for x in v.iter().skip(10).take(5) {
                    symw.push(if x.starts_with('[') {
                        J::List(x.trim_matches(|c| c == '[' || c == ']').split_whitespace().map(|w| hq(w).map(jo)).collect::<Result<_, _>>()?)
                    } else {
                        J::Null
                    });
                }
                n.set("symw", J::List(symw));
            }
            if v.len() > 16 && g(15).starts_with('[') {
                n.set("src3", jpairs(&pairs(g(15))?));
                n.set("dst3", jpairs(&pairs(g(16))?));
            }
            graph.get_mut(&th).unwrap().get_mut("nodes").unwrap().list_mut().push(n.clone());
            lastnode.insert(th, n);
            continue;
        }
        if kind == FN {
            let mut f = J::obj();
            f.set("func", J::Str(g(0).trim_matches('"').to_string()));
            f.set("regions", J::List(vec![]));
            if v.len() > 1 && g(1) != "?" && !g(1).is_empty() {
                f.set("model", J::Str(if hx(g(1))? & 0x40 != 0 { "atom" } else { "k8" }.into()));
            }
            fns.push(f);
            cur.insert(th, fns.len() - 1);
        } else if cur.contains_key(&th) && kind == REGION {
            let mut r = J::obj();
            r.set("sel", J::List(vec![]));
            r.set("ready", J::List(vec![]));
            if let Some(gr) = graph.remove(&th) {
                r.set("nodes", gr.get("nodes").cloned().unwrap());
                let sorted_set = |k: &str| {
                    let mut x: Vec<Vec<i64>> = gr.get(k).unwrap().list().iter()
                        .map(|t| t.list().iter().map(|y| y.as_i64().unwrap()).collect()).collect();
                    x.sort();
                    x.dedup();
                    jpairs(&x)
                };
                let mut al = J::obj();
                al.set("pas", sorted_set("pas"));
                al.set("memb", sorted_set("memb"));
                r.set("alias", al);
                let mut kill = J::obj();
                for e in gr.get("kill").unwrap().list() {
                    let l = e.list();
                    kill.set(&l[0].as_i64().unwrap().to_string(), l[1].clone());
                }
                r.set("kill", kill);
            }
            let fi = cur[&th];
            let regs = fns[fi].get_mut("regions").unwrap().list_mut();
            regs.push(r);
            reg.insert(th, (fi, regs.len() - 1));
        } else if reg.contains_key(&th) && kind == SEL {
            let hi = hq(g(1))?.ok_or("TypeError: unsupported operand type(s) for &: 'NoneType' and 'int'")?;
            let need = |x: Option<i64>| x.ok_or_else(|| "TypeError: unsupported operand type(s) for &: 'NoneType' and 'int'".to_string());
            let mut x = J::obj();
            x.set("op", J::Str(g(0).trim_matches('"').to_string()));
            x.set("height", J::Int(hi & 0xffff));
            x.set("lex", J::Int(hi >> 16));
            x.set("static", jo(hq(g(2))?));
            x.set("dyn", jo(hq(g(3))?));
            x.set("est", jo(hq(g(4))?));
            x.set("cycle", jo(hq(g(5))?));
            x.set("unit", jo(hq(g(6))?));
            x.set("lat", J::Int(need(hq(g(7))?)? & 0xff));
            x.set("flags", J::Int(need(hq(g(8))?)? & 0xff));
            x.set("line", J::Int(need(hq(g(10))?)? & 0xffff));
            x.set("node", if v.len() > 11 { jo(hq(g(11))?) } else { J::Null });
            let succ = if v.len() > 12 && g(12).starts_with('[') {
                let w: Vec<&str> = g(12).trim_matches(|c| c == '[' || c == ']').split_whitespace().collect();
                let mut s = vec![];
                for k in (0..w.len().saturating_sub(1)).step_by(2) {
                    s.push(jl(&[hx(w[k])?, hx(w[k + 1])?]));
                }
                J::List(s)
            } else {
                J::List(vec![])
            };
            x.set("succ", succ);
            x.set("u", if v.len() > 13 { hq(g(13))?.map_or(J::Null, |u| J::Int(u & 0xffff)) } else { J::Null });
            x.set("opc", if v.len() > 14 { jo(hq(g(14))?) } else { J::Null });
            x.set("srck", jl(&if v.len() > 15 { kinds(g(15))? } else { vec![] }));
            x.set("dstk", jl(&if v.len() > 16 { kinds(g(16))? } else { vec![] }));
            if v.len() > 20 && g(18).starts_with('[') {
                x.set("ttype", jo(hq(g(17))?));
                let (a, b) = (pairs(g(18))?, pairs(g(19))?);
                x.set("srcw", J::List(a.iter().zip(b.iter()).map(|(p, q)| jl(&[p.clone(), q.clone()].concat())).collect()));
                x.set("dstw", jpairs(&pairs(g(20))?));
            }
            let et = if v.len() > 21 { 21 } else { 17 };
            if v.len() > et && g(et).starts_with('[') && et == v.len() - 1 {
                let w: Vec<&str> = g(et).trim_matches(|c| c == '[' || c == ']').split_whitespace().collect();
                let mut e = vec![];
                for k in (0..w.len().saturating_sub(1)).step_by(2) {
                    e.push(J::Int(hx(w[k + 1])?));
                }
                x.set("etype", J::List(e));
            }
            let (fi, ri) = reg[&th];
            fns[fi].get_mut("regions").unwrap().list_mut()[ri].get_mut("sel").unwrap().list_mut().push(x);
        } else if reg.contains_key(&th) && kind == READY {
            let x = if !v.is_empty() && g(0).starts_with('[') { words(g(0))? } else { vec![] };
            let rl: Vec<J> = (0..x.len() / 2).map(|k| jl(&[x[2 * k] & 0xffff, x[2 * k + 1]])).collect();
            let (fi, ri) = reg[&th];
            fns[fi].get_mut("regions").unwrap().list_mut()[ri].get_mut("ready").unwrap().list_mut().push(J::List(rl));
        }
    }
    Ok(fns)
}

/// c2sched17.py --export: parse, add dec (and port / thr on Atom), json.dump to `out`. -> number of functions.
pub fn export(log: &str, c2: &str, src: &str, out: &str) -> Result<usize, String> {
    let mut fns = parse_j(log)?;
    let typed = parse17(log);
    for (f, tf) in fns.iter_mut().zip(typed.iter()) {
        let atom = f.get("model").and_then(|m| m.as_str()) == Some("atom");
        for (r, tr) in f.get_mut("regions").unwrap().list_mut().iter_mut().zip(tf.regions.iter()) {
            for (x, ts) in r.get_mut("sel").unwrap().list_mut().iter_mut().zip(tr.sel.iter()) {
                let ints = |k: &str| x.get(k).map(|v| v.list().iter().filter_map(|y| y.as_i64()).collect::<Vec<_>>()).unwrap_or_default();
                let dec = k8_decoder(x.get("opc").and_then(|v| v.as_i64()), &ints("srck"), &ints("dstk"))?;
                x.set("dec", jo(dec));
                if atom {
                    let tv = sel_tuple(ts);
                    x.set("port", J::Int(atom_port(&tv)?));
                    x.set("thr", J::Int(atom_throughput(&tv)?));
                }
            }
        }
    }
    let n = fns.len();
    let mut d = J::obj();
    d.set("c2", J::Str(c2.to_string()));
    d.set("src", J::Str(src.to_string()));
    d.set("functions", J::List(fns));
    std::fs::write(out, trace::pyjson::dumps(&d, None)).map_err(|e| format!("{}: {}", out, e))?;
    Ok(n)
}
