//! Re-appliable schema: planning a `define` fragment against a database's stored
//! functions.
//!
//! TypeDB re-`define`s types idempotently but refuses to `define` a function that
//! already exists (`[FUN5]`), whether or not its body changed, and validates each
//! `redefine`d function against the functions stored at that moment. To keep schema
//! application safe on an already-initialized database, a fragment is split into
//! its type statements and its individual `fun` blocks, each function is compared
//! with the stored one, and the queries are ordered so that a function is written
//! only after every function it calls: types first, then new functions (`define`)
//! and changed functions (`redefine`) callee-first. Unchanged functions are left
//! alone.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

static FUN_START: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*fun\s+([A-Za-z_][A-Za-z0-9_-]*)\s*\(").expect("valid fun-start regex")
});

static PARAM_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$[A-Za-z_][A-Za-z0-9_-]*\s*:").expect("valid parameter-name regex")
});

static CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^A-Za-z0-9_$@-])([A-Za-z_][A-Za-z0-9_-]*)\s*\(").expect("valid call regex")
});

/// One `fun` definition, without a leading `define`/`redefine` keyword.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionDef {
    /// The function's name.
    pub name: String,
    /// The definition text, from `fun` through its `return` statement.
    pub text: String,
}

/// The TypeQL code of `text`: each `#` comment outside a string is removed, and each
/// `"…"` or `'…'` string (with backslash escapes) is kept, or emptied to `""`/`''` when
/// `keep_strings` is false. A string still open at the end of a line ends there. Line
/// breaks are kept.
fn code(text: &str, keep_strings: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    let mut quote: Option<char> = None;
    while let Some(c) = chars.next() {
        let Some(q) = quote else {
            match c {
                '#' => {
                    if chars.by_ref().any(|n| n == '\n') {
                        out.push('\n');
                    }
                }
                '"' | '\'' => {
                    quote = Some(c);
                    out.push(c);
                }
                _ => out.push(c),
            }
            continue;
        };
        let c = match c {
            '\\' => match chars.next() {
                Some('\n') => '\n',
                None => break,
                Some(escaped) => {
                    if keep_strings {
                        out.push(c);
                        out.push(escaped);
                    }
                    continue;
                }
            },
            c => c,
        };
        if c == '\n' || c == q {
            quote = None;
            out.push(c);
        } else if keep_strings {
            out.push(c);
        }
    }
    out
}

impl FunctionDef {
    /// The name, parameter types and return types, whitespace removed, without
    /// parameter names or annotations: the header's code up to the `:` that ends it,
    /// however many lines it spans. Calls pass arguments by position, so renaming a
    /// parameter leaves the signature unchanged.
    fn signature(&self) -> String {
        let code = code(&self.text, false);
        let header = code
            .find("->")
            .and_then(|arrow| code[arrow..].find(':').map(|colon| &code[..arrow + colon]))
            .unwrap_or(&code);
        let header = header.split('@').next().unwrap_or(header);
        PARAM_NAME
            .replace_all(header, ":")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect()
    }

    /// The definition's code with indentation, blank lines and comments removed, for
    /// comparison with the text a database exports.
    fn normalized(&self) -> String {
        code(&self.text, true)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The names this function's code calls, other than itself; comments and strings
    /// are not read.
    fn calls(&self) -> HashSet<String> {
        CALL.captures_iter(&code(&self.text, false))
            .map(|c| c[1].to_string())
            .filter(|n| *n != self.name)
            .collect()
    }
}

/// A schema fragment split into its type statements and its functions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitSchema {
    /// Every statement outside a function, without any `define` keyword lines.
    pub types: String,
    /// Each function, in source order.
    pub functions: Vec<FunctionDef>,
}

/// Where the splitter is relative to the current function.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// Outside any function.
    Types,
    /// Inside a function, before its `return`.
    Body,
    /// Inside a function's `return` statement, before its closing `;`.
    Return,
}

/// Whether a line of code starts a `return` statement: `return` as a whole word, not
/// the start of an identifier such as `return-code`.
fn starts_return(code: &str) -> bool {
    code.strip_prefix("return").is_some_and(|rest| {
        !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    })
}

/// Splits a schema fragment made of one or more `define` blocks, reading each line's
/// code (comments and strings aside). A function ends at the `;` that closes its
/// `return` statement; a statement after it belongs to the type section, and blank
/// and comment lines after it stay with the function. A function defined twice is
/// refused.
pub fn split(schema: &str) -> Result<SplitSchema, String> {
    let mut types = String::new();
    let mut functions: Vec<FunctionDef> = Vec::new();
    let mut names: HashSet<String> = HashSet::new();
    let mut state = State::Types;
    for line in schema.lines() {
        let line_code = code(line, false);
        let trimmed = line_code.trim();
        if trimmed == "define" {
            continue;
        }
        let ignorable = trimmed.is_empty();
        if let Some(caps) = FUN_START.captures(&line_code) {
            if state != State::Types {
                let current = functions.last().map_or("", |f| f.name.as_str());
                return Err(format!(
                    "function '{current}' has no return statement before function '{}'",
                    &caps[1]
                ));
            }
            if !names.insert(caps[1].to_string()) {
                return Err(format!("function '{}' is defined twice", &caps[1]));
            }
            functions.push(FunctionDef {
                name: caps[1].to_string(),
                text: String::new(),
            });
            state = State::Body;
        } else if state == State::Body && starts_return(trimmed) {
            state = State::Return;
        }
        let target = match functions.last_mut() {
            Some(f) if state != State::Types || ignorable => &mut f.text,
            _ => &mut types,
        };
        target.push_str(line);
        target.push('\n');
        if state == State::Return && trimmed.ends_with(';') {
            state = State::Types;
        }
    }
    if state != State::Types {
        let current = functions.last().map_or("", |f| f.name.as_str());
        return Err(format!("function '{current}' has no return statement"));
    }
    Ok(SplitSchema { types, functions })
}

/// The functions stored in a database, read from its exported schema text.
pub fn stored_functions(exported: &str) -> Result<HashMap<String, FunctionDef>, String> {
    Ok(split(exported)?
        .functions
        .into_iter()
        .map(|f| (f.name.clone(), f))
        .collect())
}

/// The queries that apply a schema fragment, and the stored functions a refusal of
/// them would come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaPlan {
    /// The schema-transaction queries, in the order they run.
    pub queries: Vec<String>,
    /// Each function whose signature the plan changes and that a stored function the
    /// plan does not write calls, sorted by function name.
    pub unrewritten_callers: Vec<SignatureCallers>,
}

/// A function whose signature a plan changes, with the stored functions that call it
/// and that the plan does not write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureCallers {
    /// The function whose signature changes.
    pub function: String,
    /// The stored functions calling it, sorted.
    pub callers: Vec<String>,
}

/// What the plan does with one of the fragment's functions.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    New,
    Changed,
}

/// The plan that applies `schema` to a database storing the functions in `stored`:
/// one `define` of the type statements, then each new function `define`d and each
/// changed function `redefine`d, callee-first. When none of the fragment's functions
/// exist yet, or the fragment is an explicit `redefine`/`undefine`, it is applied
/// unchanged.
///
/// New or changed functions in this fragment that call each other are written
/// together; when one of them already exists with a different signature, the change
/// cannot be expressed as a sequence of `redefine`s (each is validated against the
/// stored versions of its callees) and the plan is refused. Any other signature change
/// is a plain `redefine`: TypeDB re-checks every stored function at commit and refuses
/// the transaction atomically when a stored caller no longer matches, and accepts a
/// compatible change.
/// [`SchemaPlan::unrewritten_callers`] lists the stored functions such a refusal would
/// come from.
pub fn plan_queries(
    schema: &str,
    stored: &HashMap<String, FunctionDef>,
) -> Result<SchemaPlan, String> {
    let whole = || SchemaPlan {
        queries: vec![schema.to_string()],
        unrewritten_callers: Vec::new(),
    };
    if code(schema, false)
        .lines()
        .any(|l| matches!(l.trim(), "redefine" | "undefine"))
    {
        return Ok(whole());
    }
    let split = split(schema)?;
    if !split.functions.iter().any(|f| stored.contains_key(&f.name)) {
        return Ok(whole());
    }

    let pending: Vec<(FunctionDef, Change)> = split
        .functions
        .into_iter()
        .filter_map(|f| match stored.get(&f.name) {
            None => Some((f, Change::New)),
            Some(s) if s.normalized() != f.normalized() => Some((f, Change::Changed)),
            Some(_) => None,
        })
        .collect();

    let mut queries = Vec::new();
    if code(&split.types, false)
        .lines()
        .any(|l| !l.trim().is_empty())
    {
        queries.push(format!("define\n{}", split.types));
    }
    for group in callee_first_groups(&pending) {
        let changed_signature: Vec<&str> = group
            .iter()
            .map(|&i| &pending[i])
            .filter(|(f, c)| *c == Change::Changed && stored[&f.name].signature() != f.signature())
            .map(|(f, _)| f.name.as_str())
            .collect();
        if group.len() > 1 && !changed_signature.is_empty() {
            let names: Vec<&str> = group.iter().map(|&i| pending[i].0.name.as_str()).collect();
            return Err(format!(
                "functions {} call each other and {} changes signature; a stored \
                 database cannot be moved to this schema by redefinition \
                 (apply it to a fresh database, or undefine the functions first)",
                names.join(", "),
                changed_signature.join(", ")
            ));
        }
        let new: String = group
            .iter()
            .filter(|&&i| pending[i].1 == Change::New)
            .map(|&i| pending[i].0.text.as_str())
            .collect();
        if !new.is_empty() {
            queries.push(format!("define\n{new}"));
        }
        for &i in &group {
            if pending[i].1 == Change::Changed {
                queries.push(format!("redefine\n{}", pending[i].0.text));
            }
        }
    }
    let unrewritten_callers = unrewritten_callers(&pending, stored);
    Ok(SchemaPlan {
        queries,
        unrewritten_callers,
    })
}

/// For each pending function whose signature differs from its stored one, the stored
/// functions that call it and that are not pending; functions with no such caller are
/// left out. Sorted by function name, and each caller list lexicographically.
fn unrewritten_callers(
    pending: &[(FunctionDef, Change)],
    stored: &HashMap<String, FunctionDef>,
) -> Vec<SignatureCallers> {
    let pending_names: HashSet<&str> = pending.iter().map(|(f, _)| f.name.as_str()).collect();
    let changed: Vec<&str> = pending
        .iter()
        .filter(|(f, c)| *c == Change::Changed && stored[&f.name].signature() != f.signature())
        .map(|(f, _)| f.name.as_str())
        .collect();
    if changed.is_empty() {
        return Vec::new();
    }
    let stored_calls: Vec<(&str, HashSet<String>)> = stored
        .values()
        .filter(|s| !pending_names.contains(s.name.as_str()))
        .map(|s| (s.name.as_str(), s.calls()))
        .collect();
    let mut out: Vec<SignatureCallers> = changed
        .into_iter()
        .filter_map(|name| {
            let mut callers: Vec<String> = stored_calls
                .iter()
                .filter(|(_, calls)| calls.contains(name))
                .map(|(caller, _)| (*caller).to_string())
                .collect();
            callers.sort();
            (!callers.is_empty()).then(|| SignatureCallers {
                function: name.to_string(),
                callers,
            })
        })
        .collect();
    out.sort_by(|a, b| a.function.cmp(&b.function));
    out
}

/// Groups the functions into strongly connected components of the call graph,
/// ordered so that every component comes after the components it calls (Tarjan's
/// algorithm emits them in that order). Members keep source order within a group.
fn callee_first_groups(functions: &[(FunctionDef, Change)]) -> Vec<Vec<usize>> {
    let index_of: HashMap<&str, usize> = functions
        .iter()
        .enumerate()
        .map(|(i, (f, _))| (f.name.as_str(), i))
        .collect();
    let edges: Vec<Vec<usize>> = functions
        .iter()
        .map(|(f, _)| {
            let mut out: Vec<usize> = f
                .calls()
                .iter()
                .filter_map(|n| index_of.get(n.as_str()).copied())
                .collect();
            out.sort_unstable();
            out
        })
        .collect();

    struct Tarjan<'a> {
        edges: &'a [Vec<usize>],
        next: usize,
        index: Vec<Option<usize>>,
        low: Vec<usize>,
        stack: Vec<usize>,
        on_stack: Vec<bool>,
        groups: Vec<Vec<usize>>,
    }
    impl Tarjan<'_> {
        fn visit(&mut self, v: usize) {
            self.index[v] = Some(self.next);
            self.low[v] = self.next;
            self.next += 1;
            self.stack.push(v);
            self.on_stack[v] = true;
            for i in 0..self.edges[v].len() {
                let w = self.edges[v][i];
                match self.index[w] {
                    None => {
                        self.visit(w);
                        self.low[v] = self.low[v].min(self.low[w]);
                    }
                    Some(wi) if self.on_stack[w] => self.low[v] = self.low[v].min(wi),
                    Some(_) => {}
                }
            }
            if Some(self.low[v]) == self.index[v] {
                let mut group = Vec::new();
                while let Some(w) = self.stack.pop() {
                    self.on_stack[w] = false;
                    group.push(w);
                    if w == v {
                        break;
                    }
                }
                group.sort_unstable();
                self.groups.push(group);
            }
        }
    }

    let n = functions.len();
    let mut t = Tarjan {
        edges: &edges,
        next: 0,
        index: vec![None; n],
        low: vec![0; n],
        stack: Vec::new(),
        on_stack: vec![false; n],
        groups: Vec::new(),
    };
    for v in 0..n {
        if t.index[v].is_none() {
            t.visit(v);
        }
    }
    t.groups
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The plan's queries.
    pub(super) fn queries(
        schema: &str,
        stored: &HashMap<String, FunctionDef>,
    ) -> Result<Vec<String>, String> {
        plan_queries(schema, stored).map(|p| p.queries)
    }

    const SCHEMA: &str = "define
  # a comment
  entity thing, owns name;
  attribute name, value string;

  fun one() -> { thing }:
      match $t isa thing;
      return { $t };

  # section header
define
  fun two($t: thing) -> boolean:
      match $t has name $n;
      return check;
";

    /// A database export: functions unindented, no comments.
    fn stored(defs: &[&str]) -> HashMap<String, FunctionDef> {
        stored_functions(&format!("define\nentity thing;\n{}", defs.join(""))).unwrap()
    }

    const ONE: &str = "fun one() -> { thing }:\n  match $t isa thing;\n  return { $t };\n";
    const TWO: &str = "fun two($t: thing) -> boolean:\n  match $t has name $n;\n  return check;\n";

    #[test]
    fn split_separates_types_from_functions() {
        let s = split(SCHEMA).unwrap();
        assert!(s.types.contains("entity thing"));
        assert!(!s.types.contains("fun "));
        assert!(!s.types.contains("define"));
        let names: Vec<_> = s.functions.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["one", "two"]);
        assert!(s.functions[0].text.starts_with("  fun one()"));
        assert!(s.functions[1].text.contains("return check;"));
    }

    #[test]
    fn a_statement_after_a_function_belongs_to_the_types() {
        let s = split(
            "define\n  fun f() -> boolean:\n    match $x isa thing;\n    return check;\n  \
             # trailing\n  thing owns name @card(0..1);\n  entity late;\n",
        )
        .unwrap();
        assert!(s.types.contains("thing owns name @card(0..1);"));
        assert!(s.types.contains("entity late;"));
        assert!(!s.functions[0].text.contains("owns"));
        assert!(s.functions[0].text.contains("# trailing"));
    }

    #[test]
    fn a_multi_line_return_stays_in_the_function() {
        let s = split("define\n  fun f() -> { thing, name }:\n    match $t isa thing, has name $n;\n    return {\n      $t, $n\n    };\n  entity late;\n").unwrap();
        assert!(s.functions[0].text.contains("$t, $n"));
        assert!(s.types.contains("entity late;"));
    }

    #[test]
    fn a_function_without_return_is_rejected() {
        let err = split("define\n  fun f() -> boolean:\n    match $x isa thing;\n  fun g() -> boolean:\n    match $x isa thing;\n    return check;\n").unwrap_err();
        assert!(err.contains("'f'"), "{err}");
    }

    #[test]
    fn fresh_database_applies_the_fragment_unchanged() {
        assert_eq!(
            queries(SCHEMA, &HashMap::new()).unwrap(),
            vec![SCHEMA.to_string()]
        );
    }

    #[test]
    fn unchanged_functions_are_left_alone() {
        let q = queries(SCHEMA, &stored(&[ONE, TWO])).unwrap();
        assert_eq!(q.len(), 1);
        assert!(q[0].starts_with("define\n") && q[0].contains("entity thing"));
        assert!(!q[0].contains("fun "));
    }

    #[test]
    fn changed_functions_are_redefined_and_new_ones_defined() {
        let old_one =
            "fun one() -> { thing }:\n  match $t isa thing, has name $n;\n  return { $t };\n";
        let q = queries(SCHEMA, &stored(&[old_one])).unwrap();
        assert_eq!(q.len(), 3);
        assert!(q[0].contains("entity thing") && !q[0].contains("fun "));
        assert!(q[1].starts_with("redefine\n  fun one()"));
        assert!(q[2].starts_with("define\n  fun two("));
    }

    #[test]
    fn a_callee_is_written_before_its_caller() {
        // `b` precedes `a` in source but calls it; both change.
        let fragment = "define
  fun b($x: thing) -> boolean:
      match let $y in a($x, $x);
      return check;
  fun a($x: thing, $z: thing) -> { thing }:
      match $x isa thing; $z isa thing;
      return { $x };
";
        let old = [
            "fun a($x: thing) -> { thing }:\n  match $x isa thing;\n  return { $x };\n",
            "fun b($x: thing) -> boolean:\n  match let $y in a($x);\n  return check;\n",
        ];
        let q = queries(fragment, &stored(&old)).unwrap();
        assert_eq!(q.len(), 2);
        assert!(q[0].starts_with("redefine\n  fun a("), "{q:?}");
        assert!(q[1].starts_with("redefine\n  fun b("), "{q:?}");
    }

    #[test]
    fn a_new_caller_is_defined_after_its_changed_callee() {
        let fragment = "define
  fun c($x: thing) -> boolean:
      match let $y in a($x, $x);
      return check;
  fun a($x: thing, $z: thing) -> { thing }:
      match $x isa thing; $z isa thing;
      return { $x };
";
        let old = ["fun a($x: thing) -> { thing }:\n  match $x isa thing;\n  return { $x };\n"];
        let q = queries(fragment, &stored(&old)).unwrap();
        assert!(q[0].starts_with("redefine\n  fun a("), "{q:?}");
        assert!(q[1].starts_with("define\n  fun c("), "{q:?}");
    }

    #[test]
    fn a_mutual_signature_change_is_refused() {
        let fragment = "define
  fun a($x: thing, $z: thing) -> { thing }:
      match let $y in b($x);
      return { $y };
  fun b($x: thing) -> { thing }:
      match let $y in a($x, $x);
      return { $y };
";
        let old = [
            "fun a($x: thing) -> { thing }:\n  match let $y in b($x);\n  return { $y };\n",
            "fun b($x: thing) -> { thing }:\n  match let $y in a($x);\n  return { $y };\n",
        ];
        let err = queries(fragment, &stored(&old)).unwrap_err();
        assert!(
            err.contains("a, b") && err.contains("changes signature"),
            "{err}"
        );
    }

    #[test]
    fn mutual_recursion_with_unchanged_signatures_is_redefined() {
        let fragment = "define
  fun a($x: thing) -> { thing }:
      match let $y in b($x); $y isa thing;
      return { $y };
  fun b($x: thing) -> { thing }:
      match let $y in a($x);
      return { $y };
";
        let old = [
            "fun a($x: thing) -> { thing }:\n  match let $y in b($x);\n  return { $y };\n",
            "fun b($x: thing) -> { thing }:\n  match let $y in a($x);\n  return { $y };\n",
        ];
        let q = queries(fragment, &stored(&old)).unwrap();
        assert_eq!(
            q,
            vec![format!(
                "redefine\n{}",
                split(fragment).unwrap().functions[0].text
            )]
        );
    }

    #[test]
    fn calls_ignore_longer_names_and_self() {
        let f = &split(
            "define\n  fun blast($r: thing) -> { thing }:\n    match let $m in blast-at($r); let $n in blast($m);\n    return { $n };\n",
        )
        .unwrap()
        .functions[0];
        assert_eq!(f.calls(), HashSet::from(["blast-at".to_string()]));
    }

    #[test]
    fn code_strips_comments_and_optionally_strings() {
        let text = "a \"x # y\" b # c\n'q\\'r' d\n\"open\ne";
        assert_eq!(code(text, true), "a \"x # y\" b \n'q\\'r' d\n\"open\ne");
        assert_eq!(code(text, false), "a \"\" b \n'' d\n\"\ne");
    }

    #[test]
    fn a_trailing_comment_after_return_closes_the_function() {
        let s = split(
            "define\n  fun f() -> boolean:\n    match $x isa thing;\n    return check; # done\n  entity late;\n",
        )
        .unwrap();
        assert_eq!(s.functions.len(), 1);
        assert!(s.types.contains("entity late;"), "{}", s.types);
    }

    #[test]
    fn calls_ignore_comments_and_strings() {
        let f = &split(
            "define\n  # see other(x)\n  fun f($t: thing) -> boolean @doc(\"Calls other(3).\"):\n    match $t has name \"other(1)\"; # other(2)\n    return check;\n",
        )
        .unwrap()
        .functions[0];
        assert!(f.calls().is_empty(), "{:?}", f.calls());

        // `b` only mentions `a` in a comment, so a signature change of `a` is not a
        // change inside a mutually recursive group.
        let fragment = "define
  fun a($x: thing, $z: thing) -> { thing }:
      match let $y in b($x);
      return { $y };
  fun b($x: thing) -> { thing }:
      match $x isa thing; # unlike a($x, $x)
      return { $x };
";
        let old = [
            "fun a($x: thing) -> { thing }:\n  match let $y in b($x);\n  return { $y };\n",
            "fun b($x: thing) -> { thing }:\n  match $x isa thing;\n  return { $x };\n",
        ];
        let q = queries(fragment, &stored(&old)).unwrap();
        assert_eq!(q.len(), 1);
        assert!(q[0].starts_with("redefine\n  fun a("), "{q:?}");
    }

    #[test]
    fn a_multi_line_signature_is_compared_whole() {
        let def = |text: &str| FunctionDef {
            name: "f".to_string(),
            text: text.to_string(),
        };
        let one_line = def(
            "fun f($x: thing, $y: name) -> boolean @doc(\"x: y\"):\n  match $x isa thing;\n  return check;\n",
        );
        let two_lines = def(
            "fun f($x: thing,\n      $y: name)\n      -> boolean:\n  match $x isa thing;\n  return check;\n",
        );
        let changed = def(
            "fun f($x: thing,\n      $y: thing) -> boolean:\n  match $x isa thing;\n  return check;\n",
        );
        assert_eq!(one_line.signature(), "funf(:thing,:name)->boolean");
        assert_eq!(two_lines.signature(), one_line.signature());
        assert_ne!(changed.signature(), one_line.signature());
    }

    #[test]
    fn a_return_prefixed_identifier_does_not_start_the_return() {
        let s = split(
            "define\n  fun f() -> { thing }:\n    match $t isa thing;\n    return-code $t;\n    return { $t };\n  entity late;\n",
        )
        .unwrap();
        assert!(
            s.functions[0].text.contains("return { $t };"),
            "{}",
            s.functions[0].text
        );
        assert!(s.types.contains("entity late;"), "{}", s.types);
        assert!(starts_return("return check;") && starts_return("return{ $t };"));
        assert!(!starts_return("return_x") && !starts_return("returns"));
    }

    #[test]
    fn a_duplicate_function_is_refused() {
        let err = split(&format!("define\n{ONE}{TWO}{ONE}")).unwrap_err();
        assert!(err.contains("'one' is defined twice"), "{err}");
    }

    #[test]
    fn a_trailing_comment_does_not_make_a_function_changed() {
        let fragment = "define\n  fun one() -> { thing }: # all things\n    match $t isa thing; # any\n    return { $t };\n";
        assert!(queries(fragment, &stored(&[ONE])).unwrap().is_empty());
    }

    #[test]
    fn a_hash_inside_a_string_is_not_a_comment() {
        let with = |name: &str| {
            format!(
                "fun one() -> {{ thing }}:\n  match $t has name \"{name}\";\n  return {{ $t }};\n"
            )
        };
        let fragment = format!("define\n{}", with("a#b"));
        assert!(
            queries(&fragment, &stored(&[&with("a#b")]))
                .unwrap()
                .is_empty()
        );
        let q = queries(&fragment, &stored(&[&with("a#c")])).unwrap();
        assert_eq!(q.len(), 1);
        assert!(q[0].starts_with("redefine\n"), "{q:?}");
    }

    /// A function `name` over `arity` things whose match body is `body`.
    fn def(name: &str, arity: usize, body: &str) -> String {
        let params: Vec<String> = (0..arity).map(|p| format!("$p{p}: thing")).collect();
        format!(
            "fun {name}({}) -> {{ thing }}:\n  match {body}\n  return {{ $p0 }};\n",
            params.join(", ")
        )
    }

    /// A function `name` over one thing that calls `callee` with it.
    fn caller(name: &str, callee: &str) -> String {
        def(name, 1, &format!("let $y in {callee}($p0);"))
    }

    /// The plan's unrewritten callers as `(function, callers)` pairs.
    fn callers(fragment: &str, defs: &[String]) -> Vec<(String, Vec<String>)> {
        let refs: Vec<&str> = defs.iter().map(String::as_str).collect();
        plan_queries(fragment, &stored(&refs))
            .unwrap()
            .unrewritten_callers
            .into_iter()
            .map(|c| (c.function, c.callers))
            .collect()
    }

    fn pair(function: &str, callers: &[&str]) -> (String, Vec<String>) {
        (
            function.to_string(),
            callers.iter().map(|c| c.to_string()).collect(),
        )
    }

    #[test]
    fn an_unchanged_caller_in_the_fragment_is_reported() {
        let old = [def("f", 1, "$p0 isa thing;"), caller("g", "f")];
        let fragment = format!(
            "define\n{}{}",
            def("f", 2, "$p0 isa thing;"),
            caller("g", "f")
        );
        assert_eq!(callers(&fragment, &old), [pair("f", &["g"])]);
    }

    #[test]
    fn a_caller_outside_the_fragment_is_reported() {
        let old = [def("f", 1, "$p0 isa thing;"), caller("g", "f")];
        let fragment = format!("define\n{}", def("f", 2, "$p0 isa thing;"));
        assert_eq!(callers(&fragment, &old), [pair("f", &["g"])]);
    }

    #[test]
    fn a_self_recursive_signature_change_reports_only_other_callers() {
        let old = [def("f", 1, "let $y in f($p0);"), caller("h", "f")];
        let fragment = format!("define\n{}", def("f", 2, "let $y in f($p0, $p1);"));
        assert_eq!(callers(&fragment, &old), [pair("f", &["h"])]);
    }

    #[test]
    fn a_body_only_change_reports_nothing() {
        // Smoke test: with no signature change there is no list to get wrong.
        let old = [def("f", 1, "$p0 isa thing;"), caller("g", "f")];
        let fragment = format!("define\n{}", def("f", 1, "$p0 isa base;"));
        assert_eq!(callers(&fragment, &old), []);
    }

    #[test]
    fn a_caller_the_plan_rewrites_is_not_reported() {
        let old = [
            def("f", 1, "$p0 isa thing;"),
            caller("g", "f"),
            caller("h", "f"),
        ];
        let fragment = format!(
            "define\n{}{}",
            def("f", 2, "$p0 isa thing;"),
            def("g", 1, "let $y in f($p0, $p0);")
        );
        assert_eq!(callers(&fragment, &old), [pair("f", &["h"])]);
    }

    #[test]
    fn callers_are_sorted() {
        let old = [
            def("a", 1, "$p0 isa thing;"),
            def("b", 1, "$p0 isa thing;"),
            def("c", 1, "$p0 isa thing;"),
            caller("z", "b"),
            caller("m", "b"),
            caller("q", "b"),
            caller("y", "a"),
            caller("d", "a"),
            caller("k", "c"),
        ];
        let fragment = format!(
            "define\n{}{}{}",
            def("c", 2, "$p0 isa thing;"),
            def("a", 2, "$p0 isa thing;"),
            def("b", 2, "$p0 isa thing;")
        );
        assert_eq!(
            callers(&fragment, &old),
            [
                pair("a", &["d", "y"]),
                pair("b", &["m", "q", "z"]),
                pair("c", &["k"])
            ]
        );
    }

    #[test]
    fn a_mention_in_a_comment_or_string_is_not_a_caller() {
        let old = [
            def("f", 1, "$p0 isa thing;"),
            def("g", 1, "$p0 has name \"f($p0)\"; # f($p0)"),
            caller("h", "f"),
        ];
        let fragment = format!("define\n{}", def("f", 2, "$p0 isa thing;"));
        assert_eq!(callers(&fragment, &old), [pair("f", &["h"])]);
    }

    #[test]
    fn a_call_to_a_longer_name_is_not_a_caller() {
        let old = [
            def("f", 1, "$p0 isa thing;"),
            def("f-at", 1, "$p0 isa thing;"),
            caller("g", "f-at"),
            caller("h", "f"),
        ];
        let fragment = format!("define\n{}", def("f", 2, "$p0 isa thing;"));
        assert_eq!(callers(&fragment, &old), [pair("f", &["h"])]);
    }

    #[test]
    fn fast_paths_report_no_callers() {
        // Smoke test: the fast path never computes a list.
        let old = [def("f", 1, "$p0 isa thing;"), caller("g", "f")];
        let refs: Vec<&str> = old.iter().map(String::as_str).collect();
        let fragment = format!("redefine\n{}", def("f", 2, "$p0 isa thing;"));
        assert_eq!(
            plan_queries(&fragment, &stored(&refs)).unwrap(),
            SchemaPlan {
                queries: vec![fragment.clone()],
                unrewritten_callers: Vec::new(),
            }
        );
    }

    #[test]
    fn a_parameter_rename_is_not_a_signature_change() {
        let fragment = "define
  fun a($y: thing) -> { thing }:
      match let $r in b($y);
      return { $r };
  fun b($y: thing) -> { thing }:
      match let $r in a($y);
      return { $r };
";
        let old = [
            "fun a($x: thing) -> { thing }:\n  match let $y in b($x);\n  return { $y };\n",
            "fun b($x: thing) -> { thing }:\n  match let $y in a($x);\n  return { $y };\n",
            "fun h($x: thing) -> { thing }:\n  match let $y in a($x);\n  return { $y };\n",
        ];
        let plan =
            plan_queries(fragment, &stored(&old)).expect("a rename in a cycle is not refused");
        assert_eq!(plan.unrewritten_callers, []);
    }

    #[test]
    fn explicit_redefine_fragment_passes_through() {
        let r = "redefine\n  fun one() -> boolean:\n    match $x isa thing;\n    return check;\n";
        assert_eq!(queries(r, &stored(&[ONE])).unwrap(), vec![r.to_string()]);
    }
}

#[cfg(test)]
// The oracle walks an adjacency matrix by index.
#[allow(clippy::needless_range_loop)]
mod prop_tests {
    use super::tests::queries;
    use super::*;
    use proptest::prelude::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Status {
        Unchanged,
        ChangedSameSig,
        ChangedDiffSig,
        New,
        /// In the database, absent from the fragment.
        StoredOnly,
    }

    #[derive(Debug, Clone)]
    struct Fun {
        calls: Vec<usize>,
        arity: usize,
        status: Status,
        decoy: usize,
    }

    /// The text of `f{i}` with `arity` parameters and `variant` in its body, calling
    /// each of `calls`; `f{decoy}(` also appears, in a comment and in a string only.
    fn text(i: usize, f: &Fun, arity: usize, variant: &str, indent: &str) -> String {
        let params: Vec<String> = (0..arity).map(|p| format!("$p{p}: thing")).collect();
        let mut t = format!("{indent}fun f{i}({}) -> boolean:\n", params.join(", "));
        t.push_str(&format!(
            "{indent}  match $x isa thing; # f{}($x)\n",
            f.decoy
        ));
        t.push_str(&format!(
            "{indent}  $x has name \"f{}($x) {variant}\";\n",
            f.decoy
        ));
        for c in &f.calls {
            t.push_str(&format!("{indent}  let $r{c} = f{c}($x);\n"));
        }
        t.push_str(&format!("{indent}  return check;\n"));
        t
    }

    fn funs() -> impl Strategy<Value = Vec<Fun>> {
        (1usize..=6).prop_flat_map(|n| {
            proptest::collection::vec(
                (
                    proptest::sample::subsequence((0..n).collect::<Vec<_>>(), 0..=n.min(3)),
                    1usize..=3,
                    prop_oneof![
                        Just(Status::Unchanged),
                        Just(Status::ChangedSameSig),
                        Just(Status::ChangedDiffSig),
                        Just(Status::New),
                        Just(Status::StoredOnly),
                    ],
                    0..n,
                )
                    .prop_map(|(calls, arity, status, decoy)| Fun {
                        calls,
                        arity,
                        status,
                        decoy,
                    }),
                n,
            )
        })
    }

    /// The fragment to apply and the stored functions it is planned against.
    fn fragment(funs: &[Fun]) -> (String, HashMap<String, FunctionDef>) {
        let mut schema = String::from("define\n  entity thing;\n");
        let mut stored = String::from("define\nentity thing;\n");
        for (i, f) in funs.iter().enumerate() {
            if f.status != Status::StoredOnly {
                schema.push_str(&text(i, f, f.arity, "v1", "  "));
            }
            match f.status {
                Status::Unchanged | Status::StoredOnly => {
                    stored.push_str(&text(i, f, f.arity, "v1", ""))
                }
                Status::ChangedSameSig => stored.push_str(&text(i, f, f.arity, "v0", "")),
                Status::ChangedDiffSig => stored.push_str(&text(i, f, f.arity + 1, "v1", "")),
                Status::New => {}
            }
        }
        (schema, stored_functions(&stored).unwrap())
    }

    /// The pending functions (new or changed) and, for each, the pending functions
    /// it calls, self-calls aside.
    fn pending_graph(funs: &[Fun]) -> Vec<Vec<bool>> {
        let pending = |i: usize| {
            matches!(
                funs[i].status,
                Status::New | Status::ChangedSameSig | Status::ChangedDiffSig
            )
        };
        let n = funs.len();
        let mut reach = vec![vec![false; n]; n];
        for (i, f) in funs.iter().enumerate() {
            for &c in &f.calls {
                if c != i && pending(i) && pending(c) {
                    reach[i][c] = true;
                }
            }
        }
        // Transitive closure (Floyd–Warshall on booleans).
        for k in 0..n {
            for i in 0..n {
                for j in 0..n {
                    reach[i][j] |= reach[i][k] && reach[k][j];
                }
            }
        }
        reach
    }

    /// Whether `f` is a fragment function the database already stores.
    fn stored_in_fragment(f: &Fun) -> bool {
        matches!(
            f.status,
            Status::Unchanged | Status::ChangedSameSig | Status::ChangedDiffSig
        )
    }

    /// The names each query of a plan writes, and whether it is a `redefine`.
    fn plan_names(queries: &[String]) -> Vec<(bool, Vec<String>)> {
        queries
            .iter()
            .map(|q| {
                let names = q
                    .lines()
                    .filter_map(|l| FUN_START.captures(l).map(|c| c[1].to_string()))
                    .collect();
                (q.starts_with("redefine"), names)
            })
            .collect()
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(256))]

        #[test]
        fn plan_is_refused_iff_a_pending_cycle_changes_signature(funs in funs()) {
            let (schema, stored) = fragment(&funs);
            let any_stored = funs.iter().any(stored_in_fragment);
            let reach = pending_graph(&funs);
            let refused = any_stored
                && (0..funs.len()).any(|i| {
                    funs[i].status == Status::ChangedDiffSig
                        && (0..funs.len()).any(|j| j != i && reach[i][j] && reach[j][i])
                });
            let got = queries(&schema, &stored);
            prop_assert_eq!(got.is_err(), refused, "{:?}: {:?}", funs, got);
        }

        #[test]
        fn plan_writes_callees_first(funs in funs()) {
            let (schema, stored) = fragment(&funs);
            prop_assume!(funs.iter().any(stored_in_fragment));
            let Ok(queries) = queries(&schema, &stored) else {
                return Ok(());
            };
            prop_assert!(queries[0].starts_with("define\n") && queries[0].contains("entity thing;"));
            let plan = plan_names(&queries[1..]);
            let mut pos: HashMap<String, (usize, bool)> = HashMap::new();
            for (q, (redefine, names)) in plan.iter().enumerate() {
                for n in names {
                    prop_assert!(pos.insert(n.clone(), (q, *redefine)).is_none(), "{} written twice", n);
                }
            }
            let reach = pending_graph(&funs);
            let same_group = |i: usize, j: usize| i == j || (reach[i][j] && reach[j][i]);
            for (i, f) in funs.iter().enumerate() {
                let name = format!("f{i}");
                match f.status {
                    Status::Unchanged | Status::StoredOnly => prop_assert!(!pos.contains_key(&name), "{} is not written", name),
                    Status::New => prop_assert_eq!(pos.get(&name).map(|p| p.1), Some(false), "{} is defined", &name),
                    Status::ChangedSameSig | Status::ChangedDiffSig => prop_assert_eq!(pos.get(&name).map(|p| p.1), Some(true), "{} is redefined", &name),
                }
            }
            for i in 0..funs.len() {
                for j in 0..funs.len() {
                    let (Some(pi), Some(pj)) = (pos.get(&format!("f{i}")), pos.get(&format!("f{j}"))) else {
                        continue;
                    };
                    if same_group(i, j) {
                        // A group's new members share one `define`, written before
                        // its changed members' `redefine`s.
                        if !pi.1 && !pj.1 {
                            prop_assert_eq!(pi.0, pj.0, "f{} and f{} share a define", i, j);
                        }
                        if !pi.1 && pj.1 {
                            prop_assert!(pi.0 < pj.0, "f{} is defined before f{}", i, j);
                        }
                    } else if reach[i][j] {
                        prop_assert!(pj.0 < pi.0, "callee f{} before caller f{}", j, i);
                    }
                }
            }
        }

        #[test]
        fn unrewritten_callers_match_the_stored_graph(funs in funs()) {
            let (schema, stored) = fragment(&funs);
            let Ok(plan) = plan_queries(&schema, &stored) else {
                return Ok(());
            };
            let expected: Vec<SignatureCallers> = (0..funs.len())
                .filter(|&i| funs[i].status == Status::ChangedDiffSig)
                .filter_map(|i| {
                    let callers: Vec<String> = (0..funs.len())
                        .filter(|&j| {
                            j != i
                                && matches!(funs[j].status, Status::Unchanged | Status::StoredOnly)
                                && funs[j].calls.contains(&i)
                        })
                        .map(|j| format!("f{j}"))
                        .collect();
                    (!callers.is_empty()).then(|| SignatureCallers { function: format!("f{i}"), callers })
                })
                .collect();
            prop_assert_eq!(plan.unrewritten_callers, expected, "{:?}", funs);
        }

        #[test]
        fn fast_paths_return_the_fragment(
            funs in funs(),
            explicit in proptest::option::of(proptest::sample::select(vec!["redefine", "undefine"])),
        ) {
            // Without an explicit keyword, the fast path is a fragment none of whose
            // functions is stored yet, whatever else the database stores.
            let funs: Vec<Fun> = match explicit {
                Some(_) => funs,
                None => funs
                    .into_iter()
                    .map(|f| match f.status {
                        Status::StoredOnly => f,
                        _ => Fun { status: Status::New, ..f },
                    })
                    .collect(),
            };
            let (mut schema, stored) = fragment(&funs);
            if let Some(keyword) = explicit {
                schema = format!("{keyword}\n{}", &schema["define\n".len()..]);
            }
            prop_assert_eq!(
                plan_queries(&schema, &stored),
                Ok(SchemaPlan { queries: vec![schema.clone()], unrewritten_callers: Vec::new() })
            );
        }
    }
}
