//! A check on how the schema functions recurse.
//!
//! TypeDB evaluates a call on a server thread, and a call whose argument is bound by the
//! function's own body nests one level deeper for each level of data. Past about 32 levels
//! that overflows the thread's stack and ends the server process. A function that calls
//! itself only with its own parameters, unchanged, is evaluated as one repeated call and
//! does not nest.

use std::collections::{BTreeMap, BTreeSet};

use gecko_engine::db::schema_apply::split;

use crate::belief_edge::strip_comments_and_strings;

/// A call: the name before the parentheses, and its arguments.
type Call = (String, Vec<String>);

/// The names of the functions in `fragment` that call themselves with anything but their
/// own parameters, or that reach themselves through another function.
fn unsafe_recursion(fragment: &str) -> BTreeSet<String> {
    let functions: BTreeMap<String, (Vec<String>, Vec<Call>)> = split(fragment)
        .expect("the fragment splits into functions")
        .functions
        .into_iter()
        .map(|f| (f.name, parameters_and_calls(&f.text)))
        .collect();
    functions
        .iter()
        .filter(|(name, (parameters, calls))| {
            let nests = calls
                .iter()
                .any(|(callee, arguments)| callee == *name && arguments != parameters);
            nests || reaches_itself_through_another(name, &functions)
        })
        .map(|(name, _)| name.clone())
        .collect()
}

fn reaches_itself_through_another(
    name: &str,
    functions: &BTreeMap<String, (Vec<String>, Vec<Call>)>,
) -> bool {
    let callees = |f: &str| -> Vec<String> {
        functions
            .get(f)
            .map(|(_, calls)| calls.iter().map(|(callee, _)| callee.clone()).collect())
            .unwrap_or_default()
    };
    let mut pending: Vec<String> = callees(name).into_iter().filter(|c| c != name).collect();
    let mut seen = BTreeSet::new();
    while let Some(callee) = pending.pop() {
        if callee == name {
            return true;
        }
        if seen.insert(callee.clone()) {
            pending.extend(callees(&callee));
        }
    }
    false
}

/// A function's parameter names, and every `name(…)` in the code after its header.
fn parameters_and_calls(definition: &str) -> (Vec<String>, Vec<Call>) {
    let code = strip_comments_and_strings(definition);
    let (_, parameters) = calls(&code).swap_remove(0);
    let parameters = parameters
        .iter()
        .map(|p| p.split(':').next().unwrap_or(p).trim().to_string())
        .collect();
    let arrow = code.find("->").expect("a function has a return type");
    let body = code[arrow..].find(':').expect("a header ends with ':'") + arrow;
    (parameters, calls(&code[body..]))
}

/// Every `name(…)` in `code`, nested ones included, in source order.
fn calls(code: &str) -> Vec<Call> {
    let in_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
    code.match_indices('(')
        .filter_map(|(open, _)| {
            let before = code[..open].trim_end();
            let start = before.trim_end_matches(in_name).len();
            let name = &before[start..];
            let is_label = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && !before[..start].ends_with(['$', '@']);
            is_label.then(|| (name.to_string(), arguments(&code[open + 1..])))
        })
        .collect()
}

/// The comma-separated arguments up to the parenthesis that closes the call.
fn arguments(code: &str) -> Vec<String> {
    let mut arguments = vec![String::new()];
    let mut depth = 0usize;
    for c in code.chars() {
        match c {
            ')' if depth == 0 => break,
            ',' if depth == 0 => {
                arguments.push(String::new());
                continue;
            }
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        arguments.last_mut().expect("never empty").push(c);
    }
    arguments.iter().map(|a| a.trim().to_string()).collect()
}

/// catches: a check that passes everything, or that reads a comment, a string, a header or
/// a relation pattern as a call.
#[test]
fn the_check_catches_each_unsafe_call() {
    let f = |body: &str| {
        format!(
            "define\n  fun f($r: t, $s: u) -> {{ t }} @doc(\"Calls f($mid, $s).\"):\n    match\n      {body}\n    return {{ $m }};\n"
        )
    };
    let g = |body: &str| {
        format!("  fun g($x: t) -> {{ t }}:\n    match\n      {body}\n    return {{ $m }};\n")
    };
    let cases: [(String, &[&str]); 11] = [
        (f("let $m in f($r, $s);"), &[]),
        (f("let $m in f( $r ,\n $s );"), &[]),
        (f("let $m in f($mid, $s);"), &["f"]),
        (f("let $m in f($s, $r);"), &["f"]),
        (f("let $m in f($r, $s + 1);"), &["f"]),
        (f("let $m in f(g($r), $s);") + &g("$m is $x;"), &["f"]),
        (
            f("let $m in g($r);") + &g("let $m in f($x, $x);"),
            &["f", "g"],
        ),
        (f("let $m in g($r);") + &g("$m is $x;"), &[]),
        (f("$m is $r; # let $m in f($mid, $s);"), &[]),
        (f("$m has name \"f($mid, $s)\";"), &[]),
        (f("edge (source: $r, target: $m);"), &[]),
    ];
    for (fragment, want) in cases {
        let want: BTreeSet<String> = want.iter().map(|n| n.to_string()).collect();
        assert_eq!(unsafe_recursion(&fragment), want, "{fragment}");
    }
}

/// catches: `blast-radius`, or a function it calls, nesting a call per level of data.
#[test]
fn only_the_known_functions_recurse_unsafely() {
    assert_eq!(
        unsafe_recursion(crate::MEM_FUNCTIONS),
        [
            "canonical-entity-as-of",
            "canonical-entity-at",
            "derivation-chain"
        ]
        .map(String::from)
        .into(),
    );
}
