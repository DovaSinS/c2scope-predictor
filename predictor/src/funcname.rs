//! r11 item 6: --func by plain name for templates, operators and files with a constructor of the same class.
//!
//! Round 14: `--func operator()` found nothing (a member-template operator is `??$?R...`), `--func ForEach` matched
//! 3 functions (the lambda's and a functor's `operator()` return a `ForEachResult`), `--func QuickCreate` matched 2
//! (the class `AccountQuickCreateFlow`'s constructor `??0AccountQuickCreateFlow@` holds the word). Only the decorated
//! name worked. Here a decorated name's own name token (and its scopes) is read and compared with the --func value as a
//! whole word, so each of those finds exactly the function meant.

/// MSVC operator codes after `??` (and after `??$?` in a template operator).
const OPS: [(&str, &str); 45] = [
    ("_0", "operator/="), ("_1", "operator%="), ("_2", "operator>>="), ("_3", "operator<<="), ("_4", "operator&="),
    ("_5", "operator|="), ("_6", "operator^="), ("_U", "operator new[]"), ("_V", "operator delete[]"),
    ("0", "ctor"), ("1", "dtor"), ("2", "operator new"), ("3", "operator delete"), ("4", "operator="),
    ("5", "operator>>"), ("6", "operator<<"), ("7", "operator!"), ("8", "operator=="), ("9", "operator!="),
    ("A", "operator[]"), ("B", "operator cast"), ("C", "operator->"), ("D", "operator*"), ("E", "operator++"),
    ("F", "operator--"), ("G", "operator-"), ("H", "operator+"), ("I", "operator&"), ("J", "operator->*"),
    ("K", "operator/"), ("L", "operator%"), ("M", "operator<"), ("N", "operator<="), ("O", "operator>"),
    ("P", "operator>="), ("Q", "operator,"), ("R", "operator()"), ("S", "operator~"), ("T", "operator^"),
    ("U", "operator|"), ("V", "operator&&"), ("W", "operator||"), ("X", "operator*="), ("Y", "operator+="),
    ("Z", "operator-="),
];

/// A decorated name's parts: its own name token (`ForEach`, `operator()`, `ctor`, `dtor`, `QuickCreate`) and its
/// scopes innermost first (`BSTArray`, `Account`, `bnet`). Plain (undecorated) names give themselves, no scopes.
pub fn parts(name: &str) -> (String, Vec<String>) {
    let n = name.trim().trim_matches('"');
    if !n.starts_with('?') {
        let segs: Vec<&str> = n.split("::").filter(|s| !s.is_empty()).collect();
        let last = segs.last().map(|s| s.split('<').next().unwrap_or(s).trim().to_string()).unwrap_or_default();
        let mut scopes: Vec<String> = segs[..segs.len().saturating_sub(1)].iter().rev().map(|s| s.split('<').next().unwrap_or(s).to_string()).collect();
        // `C::C` / `C::~C`: constructor / destructor
        let last = if scopes.first().map_or(false, |s| *s == last) { "ctor".to_string() } else if scopes.first().map_or(false, |s| format!("~{}", s) == last) { "dtor".to_string() } else { last };
        scopes.retain(|s| !s.is_empty());
        return (last, scopes);
    }
    let mut rest = &n[1..];
    let mut tok = String::new();
    // `??$name@targs@scope@@`, `??$?Rtargs@...` (template operator), `??R...`, `??0Class@`, `?name@scope@@`
    if let Some(r) = rest.strip_prefix("?$") {
        if let Some(op) = r.strip_prefix('?') {
            if let Some((code, t)) = op_code(op) {
                tok = t.to_string();
                rest = skip_template_args(&op[code.len()..]);
            }
        } else {
            let (id, r2) = r.split_once('@').unwrap_or((r, ""));
            tok = id.to_string();
            rest = skip_template_args(r2);
        }
    } else if let Some(op) = rest.strip_prefix('?') {
        if let Some((code, t)) = op_code(op) {
            tok = t.to_string();
            rest = &op[code.len()..];
        }
    } else {
        let (id, r2) = rest.split_once('@').unwrap_or((rest, ""));
        tok = id.to_string();
        rest = r2;
    }
    // the scopes up to `@@`: plain ids, or `?$Tmpl@args@` templates (name kept, arguments skipped)
    let mut scopes = Vec::new();
    while !rest.is_empty() && !rest.starts_with('@') {
        if let Some(r) = rest.strip_prefix("?$") {
            let (id, r2) = r.split_once('@').unwrap_or((r, ""));
            scopes.push(id.to_string());
            rest = skip_template_args(r2);
        } else {
            let (id, r2) = rest.split_once('@').unwrap_or((rest, ""));
            scopes.push(id.to_string());
            rest = r2;
        }
    }
    if tok == "ctor" || tok == "dtor" {
        if let Some(c) = scopes.first() {
            tok = if tok == "ctor" { format!("{}::ctor", c) } else { format!("{}::dtor", c) };
            tok = tok.rsplit("::").next().unwrap_or("").to_string();
        }
    }
    (tok, scopes)
}

fn op_code(s: &str) -> Option<(&'static str, &'static str)> {
    OPS.iter().find(|(c, _)| s.starts_with(c)).map(|(c, t)| (*c, *t))
}

/// Skips a template argument list in a decorated name (`Ulambda@@HV012@@@` ..) past its closing `@`; "" when the
/// text is not understood (the scopes after it are then unknown).
fn skip_template_args(s: &str) -> &str {
    targs(s).unwrap_or("")
}

fn targs(mut s: &str) -> Option<&str> {
    loop {
        if let Some(r) = s.strip_prefix('@') {
            return Some(r);
        }
        if s.is_empty() {
            return None;
        }
        s = ty(s)?;
    }
}

/// A qualified name `frag@frag@@` (a fragment: an id, a back-reference digit, or `?$tmpl@args@`), past its end.
fn qname(mut s: &str) -> Option<&str> {
    loop {
        if let Some(r) = s.strip_prefix('@') {
            return Some(r);
        }
        let c = *s.as_bytes().first()?;
        if c.is_ascii_digit() {
            s = &s[1..];
        } else if let Some(r) = s.strip_prefix("?$") {
            let (_, r2) = r.split_once('@')?;
            s = targs(r2)?;
        } else {
            let (_, r2) = s.split_once('@')?;
            s = r2;
        }
    }
}

fn number(s: &str) -> Option<&str> {
    let s = s.strip_prefix('?').unwrap_or(s);
    let c = *s.as_bytes().first()?;
    if c.is_ascii_digit() { Some(&s[1..]) } else { s.split_once('@').map(|x| x.1) }
}

/// One type in a decorated name, past its end.
fn ty(s: &str) -> Option<&str> {
    let b = s.as_bytes();
    match *b.first()? {
        b'V' | b'U' | b'T' => qname(&s[1..]),
        b'W' => qname(s.get(2..)?),
        b'P' | b'Q' | b'R' | b'S' | b'A' | b'B' => {
            let mut r = &s[1..];
            while r.starts_with('E') || r.starts_with('I') || r.starts_with('F') {
                r = &r[1..];
            }
            ty(r.get(1..)?) // the cv letter, then the pointee
        }
        b'$' => {
            if let Some(r) = s.strip_prefix("$$C").or_else(|| s.strip_prefix("$$Q")).or_else(|| s.strip_prefix("$$R")) {
                let r = if s.starts_with("$$C") { r.get(1..)? } else { r.get(1..)? };
                ty(r)
            } else if let Some(r) = s.strip_prefix("$0") {
                number(r)
            } else {
                None
            }
        }
        b'0'..=b'9' => Some(&s[1..]),
        b'_' => s.get(2..),
        b'X' | b'C' | b'D' | b'E' | b'F' | b'G' | b'H' | b'I' | b'J' | b'K' | b'M' | b'N' | b'O' => Some(&s[1..]),
        _ => None,
    }
}

/// The --func value as (token, scopes): `operator()`, `LuaFunction<void>::operator()<...>`, `ForEach`,
/// `bnet::Account::QuickCreate`, `C::C`.
fn pat_parts(pat: &str) -> (String, Vec<String>) {
    let p: Vec<char> = pat.trim().chars().collect();
    let mut segs: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut i = 0;
    while i < p.len() {
        let rest: String = p[i..].iter().collect();
        if depth == 0 && cur.trim().is_empty() && rest.starts_with("operator") {
            // the longest operator symbol that follows (`operator()`, `operator<<`, `operator<`), template args after
            let after = rest[8..].trim_start();
            let skip = rest.len() - 8 - after.len();
            let best = OPS.iter().map(|(_, t)| *t).filter(|t| t.starts_with("operator") && t.len() > 8 && after.starts_with(t[8..].trim_start())).max_by_key(|t| t.len());
            if let Some(t) = best {
                cur = t.to_string();
                i += 8 + skip + t[8..].trim_start().chars().count();
                continue;
            }
        }
        let c = p[i];
        if depth == 0 && c == ':' && i + 1 < p.len() && p[i + 1] == ':' {
            segs.push(std::mem::take(&mut cur));
            i += 2;
            continue;
        }
        if c == '<' {
            depth += 1;
        } else if c == '>' {
            depth -= 1;
        } else if depth == 0 {
            cur.push(c);
        }
        i += 1;
    }
    segs.push(cur);
    let segs: Vec<String> = segs.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let last = segs.last().cloned().unwrap_or_default();
    let scopes: Vec<String> = segs[..segs.len().saturating_sub(1)].iter().rev().cloned().collect();
    let last = if scopes.first().map_or(false, |s| *s == last) { "ctor".into() } else if scopes.first().map_or(false, |s| format!("~{}", s) == last) { "dtor".into() } else { last };
    (last, scopes)
}

/// Does decorated NAME have PAT's name token and (when given) its scopes, innermost first?
pub fn token_match(pat: &str, name: &str) -> bool {
    let (pt, ps) = pat_parts(pat);
    let (nt, ns) = parts(name);
    if pt.is_empty() || nt != pt {
        return false;
    }
    ps.iter().enumerate().all(|(i, s)| ns.get(i).map_or(false, |n| n == s))
}

/// Picks the function PAT means among NAMES (decorated): the exact name; else the one whose name token (and scopes)
/// match; else, among several such (template instances), the one named like HINT (the pack's decorated name) or
/// holding `FUN_`. Err: the candidates to choose from (empty: none matched by token either).
pub fn resolve<'a>(pat: &str, names: &[&'a str], hint: Option<&str>) -> Result<&'a str, Vec<&'a str>> {
    if let Some(n) = names.iter().find(|n| n.trim_matches('"') == pat) {
        return Ok(n);
    }
    if pat.starts_with('?') {
        return Err(Vec::new());
    }
    let hits: Vec<&'a str> = names.iter().copied().filter(|n| token_match(pat, n)).collect();
    match hits.len() {
        0 => Err(Vec::new()),
        1 => Ok(hits[0]),
        _ => {
            if let Some(h) = hint {
                if let Some(n) = hits.iter().find(|n| n.trim_matches('"') == h) {
                    return Ok(n);
                }
            }
            let fun: Vec<&'a str> = hits.iter().copied().filter(|n| n.contains("FUN_")).collect();
            if fun.len() == 1 {
                return Ok(fun[0]);
            }
            Err(hits)
        }
    }
}

/// The name token of the function in the source (for finding its body): `FUN_14290f2f0`, `operator()`, `ForEach`.
pub fn src_token(func: &str) -> String {
    let (t, _) = if func.starts_with('?') { parts(func) } else { pat_parts(func) };
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    // the decorated names of round 14's three failures, as the tool listed them
    const FOREACH: [&str; 3] = [
        "??Rlambda_141b22df0@@QEBA?AW4ForEachResult@BSContainer@@AEBV?$BSTSmartPointer@VBSInputEnableLayer@@UBSTSmartPointerIntrusiveRefCount@@@@@Z",
        "??R?$CallFunctorT@$$CBUlambda_141b22df0@@V?$BSTArrayIterator@V?$BSTSmartPointer@VBSInputEnableLayer@@UBSTSmartPointerIntrusiveRefCount@@@@@@@@QEBA?AW4ForEachResult@BSContainer@@XZ",
        "??$ForEach@Ulambda_141b22df0@@@?$BSTArray@V?$BSTSmartPointer@VBSInputEnableLayer@@UBSTSmartPointerIntrusiveRefCount@@@@VBSTArrayHeapAllocator@@@@QEAA?AW4ForEachResult@BSContainer@@AEBUlambda_141b22df0@@@Z",
    ];
    const QUICK: [&str; 2] = [
        "??0AccountQuickCreateFlow@bnet@@QEAA@AEBVGlobalInfo@1@PEBVIHttpConnectionProvider@1@AEBVAccountQuickCreationInfo@1@W4Platform@1@AEAVIJobCollection@1@AEBVOnOperationCompleted@1@AEBV?$Callback@V?$UniquePtr@VAccountResult@bnet@@@bnet@@VAccountAuthenticationStatus@2@@1@@Z",
        "?QuickCreate@Account@bnet@@SA?AUHandle@@AEBVAccountQuickCreationInfo@2@AEBV?$Callback@V?$UniquePtr@VAccountResult@bnet@@@bnet@@VAccountAuthenticationStatus@2@@2@@Z",
    ];

    #[test]
    fn foreach_picks_the_template_not_the_lambdas() {
        assert_eq!(resolve("ForEach", &FOREACH, None), Ok(FOREACH[2]));
        assert_eq!(resolve("BSTArray::ForEach", &FOREACH, None), Ok(FOREACH[2]));
        assert_eq!(parts(FOREACH[0]).0, "operator()");
        assert_eq!(parts(FOREACH[2]), ("ForEach".to_string(), vec!["BSTArray".to_string()]));
    }

    #[test]
    fn quickcreate_picks_the_method_not_the_ctor() {
        assert_eq!(resolve("QuickCreate", &QUICK, None), Ok(QUICK[1]));
        assert_eq!(resolve("bnet::Account::QuickCreate", &QUICK, None), Ok(QUICK[1]));
        assert_eq!(resolve("AccountQuickCreateFlow::AccountQuickCreateFlow", &QUICK, None), Ok(QUICK[0]));
        assert_eq!(parts(QUICK[1]), ("QuickCreate".to_string(), vec!["Account".to_string(), "bnet".to_string()]));
    }

    #[test]
    fn member_template_operator_call_is_found() {
        // W264's function: LuaFunction<void>::operator()<LuaObject,int,LuaObject>, among the inline helpers traced
        let names = [
            "?lua_gettop@hkbInternal@@YAHPEAUlua_State@1@@Z",
            "?Push@LuaObject@LuaPlus@hkbInternal@@QEBAXPEAUlua_State@3@@Z",
            "??$?RVLuaObject@LuaPlus@hkbInternal@@HV012@@?$LuaFunction@X@LuaPlus@hkbInternal@@QEAAXVLuaObject@12@H0@Z", // the claim pack's pdb decorated name
        ];
        assert_eq!(resolve("operator()", &names, None), Ok(names[2]));
        assert_eq!(resolve("LuaFunction<void>::operator()<LuaObject,int,LuaObject>", &names, None), Ok(names[2]));
        assert_eq!(parts(names[2]).0, "operator()");
        assert_eq!(parts(names[2]).1, ["LuaFunction", "LuaPlus", "hkbInternal"]);
        assert_eq!(src_token("operator()"), "operator()");
    }

    #[test]
    fn ambiguous_instances_list_or_take_the_hint() {
        let names = ["??$F@H@C@@QEAAXXZ", "??$F@M@C@@QEAAXXZ"];
        assert_eq!(resolve("F", &names, None), Err(names.to_vec()));
        assert_eq!(resolve("F", &names, Some("??$F@M@C@@QEAAXXZ")), Ok(names[1]));
        assert_eq!(resolve("G", &names, None), Err(vec![]));
        assert_eq!(src_token("?FUN_14290f2f0@?$ConnectTraversal@UClusterPathNode@Umbra@@@Umbra@@QEAA?AUClusterPathNode@2@AEAM@Z"), "FUN_14290f2f0");
    }
}
