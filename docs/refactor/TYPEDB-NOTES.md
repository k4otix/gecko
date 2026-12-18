# TypeDB implementation notes

Observed on the live engine (TypeDB 3.12, re-checked on 3.15.0); recorded so they are not
re-derived. Unless a note says otherwise, it holds on 3.15.0. Moved verbatim from the
owed-work ledger on 2026-11-24.

GECKO runs on TypeDB 3.16.0-rc1. A note whose named test passed against 3.16.0-rc1 says
"Re-checked on 3.16.0-rc1"; the full suite passed there on 2026-12-17. Any other note keeps
the version it was observed on.

The probes in `gecko-bin/tests/schema_probe_bitemporal.rs`, including
`shipped_two_axis_reads_over_10k_beliefs`, ran against the pre-bitemporal schema fixtures
and were cut with them under D-ALPHA; they remain in git history up to commit `8bf1131`.

- **`[DEX15]` — a changed type annotation is not re-`define`-able.** Re-`define` is a no-op
  only for an identical definition; a different `@doc` on an existing type is refused.
  `redefine relation <name> @doc("…");` replaces it. (REVIEW D1.)
- **`[REP3]`/`[REX38]` — functions are validated one at a time on `redefine`,** against the
  stored versions of their callees, even inside a single `redefine` block. Callee-first order
  is required for a coordinated signature change. (REVIEW D2.)
- **`[REX27]` — `redefine` of an identical `owns … @card(…)` is an error,** so a type statement
  carried into a function's `redefine` text fails on re-apply. (REVIEW D3.)
- **`[FUN5]` — a persisted function is immutable under `define`,** for a changed and for a
  byte-identical body alike. (SPEC-W2-W3 §1.4, P-REDEF.)
- **`[REP1]` value-into-attribute.** `insert $x has attr $v` where `$v` is a function- or
  `reduce`-returned value fails at compile ("cannot be declared as both a 'Attribute' and as
  a 'Value'"). Writers that persist a computed score must bind an attribute instance; a
  `given` parameter with `has attr == $p` is fine (the populations writer uses that form).
- **`[REP35]` parameterized `update`.** `update $o has valid-to == $t;` with `$t` a `given`
  datetime works; `update $o has valid-to $t;` is refused ("declared as both a 'Value' and as a
  'Attribute'"). On an owns `@card(0..1)` attribute, `update` inserts the value when the
  instance has none and replaces it when it has one, with no cardinality error. Guarded by
  `not { $o has valid-to $vt; $vt <= $t; }`, it never extends an earlier value. Observed on
  3.15.0, 2026-11-25.
- **A role-only relation with `has` inside `not` persists in a function.** `not { supersession
  (superseded: $b), has created-at $ca; $ca <= $t; };` defines in a function body, and the
  exported text re-plans with no rewrite, so the anonymous form needs no `$s isa … links`.
  Observed on 3.15.0, 2026-11-25.
- **`let $x in <single-valued fn>` yields one row.** A `return first` scalar is coerced to a
  one-row stream, so `select-for-context`'s `let $score in retrieval-score($b, $now)` is
  well-formed. Settled.
- **`database.schema()` exports each function's source text verbatim** (unindented, comments
  dropped), so the schema planner can compare a fragment's function with the stored one after
  normalizing whitespace and comments.
- **Nested negation works in a write's `match`** — `not { $o isa population-member, links (…);
  not { $o has valid-to $vt; }; };` guards an `insert` against a second open row.
- **Write answers are countable.** Under `query_with_rows`, `match … insert` and
  `match … update` answers are row streams with one row per match (counts of 0, 1 and 2 were
  all observed). `GraphWrite.expect_rows` relies on this.
- **The live check dropped its `@key`/`@unique` condition.** Matching on annotations returns
  `[REP254]` (not implemented; still so on 3.16.0-rc1, probed 2026-12-17 with
  `match $t owns $a @key;`, which is why `gecko-engine/src/db/required.rs` parses the
  required set from the schema text). An ambiguous key is still refused at commit by the expect-1
  row count.
- **Unknown labels error; unmet conditions return empty.** On 3.15.0 a query naming a type,
  relation, attribute or scoped role (`rel:role`) the schema lacks raises `INF2` ("Type label
  'x' not found."), and an unknown role in `relates` raises `INF3` ("Role label not found
  'x'."). A known type that fails the condition (`$t label belief; $t plays x:y;` with no
  such `plays`) returns no rows. 3.12 also raised `FCP1` for some unsatisfiable patterns. The
  graph readers turn `INF2`/`INF3` into `EpistemicError::SchemaMismatch` (the runtime's
  `SCHEMA_MISSING`, 409). The live check passes only on a returned row: no rows is a
  `SchemaMismatch` naming the relation, and a failed read keeps its own class, so a DB outage
  during the check is `Unreachable` or `Storage`, never the caller's input.
- **The memory-item backstop uses a negation.** It is written as
  `$m label memory-item; not { $s sub $m; $s sub P; };` and passes when it returns one
  document. On 3.12 the pass-on-empty form raised `FCP1`; on 3.15.0 it returns no rows.
- **`reduce … count` over an unsatisfiable pattern panicked the 3.12 server**
  (`compiler/executable/reduce.rs:132`). Fixed in 3.15.0 (typedb#8021): the same query returns
  a count of 0.
- **Alias definitions are unimplemented** (`[DEX1]`, still so on 3.15.0). The registry refuses any `alias` in
  extension fragments regardless.
- **Types and roles can be renamed** (since 3.12.2): `redefine <type> label <new>;` and
  `redefine <relation>:<role> label <new>;` both commit on 3.15.0. The registry refuses
  either in an extension fragment.
- **Optional variables are dereferenced explicitly** (3.15.0). Fetching a `try`-bound
  variable needs `$v?`; the bare form still works but logs a deprecation warning that says
  it will fail in the next version. `try` in a write stage is deprecated in favor of
  `if { isset $v; } then { … }`.
- **`plays … @card(1..)` is checked at commit, not at `insert`.** With `belief plays
  belief-validity:subject @card(1..)` defined, a belief inserted with no row is accepted by the
  query; the transaction's commit then fails with `[CNT5]` ("found 0 instances", naming
  `belief-validity:subject`). The same `define` and a belief with a row commit. Observed on
  3.15.0, 2026-11-30 (`schema_probe_bitemporal.rs`).
- **A schema transaction takes data writes after a `define`.** `define`, a `match … insert`
  backfill (`insert belief-validity (subject: $b), has $vf, has recorded-from <literal>;`),
  stored-function `redefine`s, `delete has … of $b`, and `undefine owns` all run and commit in
  one schema transaction, over both the shipped schema (`@card(1)`) and the pre-tightening
  fixture (`@card(0..1)`). Observed on 3.15.0, 2026-11-30.
- **`undefine owns <attr> from belief;` is refused while a belief holds the attribute,** at the
  `undefine` query itself, with `[SVL51]` ("when it has existing matching instances"), not at
  commit. The deletes must run first. Observed on 3.15.0, 2026-11-30.
- **A schema commit re-checks stored functions, so the ones reading the attribute are
  redefined before the `undefine`.** The upgrade redefines `believed-at` and `gate` (shipped)
  and `canonical-step-at` (shipped) or `canonical-entity-at` (pre-tightening, which has no
  `canonical-step-at`) over `holds-at` before `undefine owns`, and the transaction commits.
  Observed on 3.15.0, 2026-11-30.
- **A `redefine` that changes a function's signature is checked against every stored caller
  at commit.** An incompatible change fails the commit (`[SRV18]`/`[TSV6]` over `[SCT5]` and
  the `[REP*]` cause) and leaves every stored function as it was; a compatible one commits
  and the callers keep running. The refusal names the changed function, never the stored
  caller. Types `entity base; entity thing sub base;`, one `thing` instance:

  | Shape | Change | Re-apply | Stored caller after | Fresh database |
  |---|---|---|---|---|
  | caller unchanged in the fragment | `f($x: thing)` → `f($x: base)` | commits | runs | — |
  | caller unchanged in the fragment | `f` gains a parameter | refused at commit, `[REP3]` | unchanged, runs | refused, `[REP3]` |
  | caller in another fragment | `f` gains a parameter | refused at commit, `[REP3]` | unchanged, runs | — |
  | caller in another fragment | `f($x: thing)` → `f($x: base)` | commits | runs | — |
  | self-recursive | `r` gains a parameter, calling itself with it | commits | runs (new arity) | — |
  | `f0 ↔ f1`, `f1` unchanged | `f0` widened to `base` | commits | runs | — |
  | `f0 ↔ f1`, `f1` unchanged | `f0` gains a parameter | refused at commit, `[REP3]` | unchanged, runs | refused, `[REP3]` |
  | `f0 ↔ f1` | both rename their parameter | commits | runs | — |
  | caller in another fragment | `h() -> { thing }` → `h() -> { thing, base }` | refused at commit, `[REP2]` | unchanged, runs | — |

  A re-`define` of an entity with a changed `@doc` is refused at the query (`[DEX15]`), before
  any later query of the transaction runs. Observed on 3.15.0, 2026-12-12
  (`gecko-bin/tests/schema_reapply_probe.rs`).
- **In an `insert`, a matched attribute instance attaches as `has $vf`, not `has valid-from
  $vf`.** The typed form is refused with `[WCP1]` ("Illegal 'isa' provided for variable 'vf'
  that is input from a previous stage"); `insert … has $vf` and `insert $v has $vt` commit,
  including after `update` in the `match … update … insert` pipeline. Observed on 3.15.0,
  2026-11-30.
- **A matched attribute instance of one type cannot be written as another type.**
  `insert … has recorded-from $vf` with `$vf` a `valid-from` instance is refused with `[INF11]`
  (no compatible types). Observed on 3.15.0, 2026-11-30.
- **A `match … update … insert` pipeline commits as one countable query.** Under
  `query_with_rows`, the truncate pipeline (spec §3.2 op 4) returns one answer row for one
  match. `update $v has recorded-to == $now;` closes the old row, and the `insert` after it
  still sees `$o`, `$vf`, `$eff` and `$now` and writes the new row (`has $vf`, `has valid-to ==
  $eff`, `has recorded-from == $now`, no `recorded-to`). Both rows own the one `valid-from`
  attribute instance. Observed on 3.15.0, 2026-11-30.
- **A `-> datetime` function returning `first $start` after `let $start = $vf;` is sortable.**
  `let $vf in held-since($b, $t); sort $vf desc;` orders two beliefs by interval start, and
  `asc` reverses it. Observed on 3.15.0, 2026-11-30.
- **A value copies across attribute types in pure TQL through the value form.**
  `has recorded-from == $vf` with `$vf` a matched `valid-from` instance commits, as does
  `let $x = $vf; … has recorded-from == $x`, and the same for a `supersession`'s `created-at`
  into `valid-to` (`has valid-to == $ca`, or via `let`). Only the instance form
  (`has recorded-from $vf`, `has valid-to $ca`) is refused, with `[INF11]`. So `[REP1]` does not
  apply to a matched attribute instance on 3.15.0. Observed on 3.15.0, 2026-11-30.
- **Overlapping writes to a checked-cardinality `has` or `plays` conflict at commit.** Two
  write transactions from separate connections, both doing their work before either commits,
  conflict as predicted: the second commit fails with `[STC2]` ("isolation conflict:
  Transaction uses a lock held by a concurrent commit") for (a) two `update $v has recorded-to`
  on one `belief-validity` row (`recorded-to @card(0..1)`), (b) two `update $o has belief-state`
  on one belief (`@card(1)`), and (c) two `supersession` inserts on one belief with
  `belief plays supersession:superseded @card(0..1)` defined. The first commit succeeds. With
  the card absent, (c) lets both commit, so the card is what takes the lock. Updates on two
  different beliefs both commit. So a supersede racing a supersede or a retract commits
  exactly one, as KNOWN-LIMITATIONS' "Bitemporal recall" records. Observed on 3.15.0,
  2026-11-30.
- **A delete conflicts at commit with a concurrent write that matched what it deletes,
  in either commit order.** On two connections, transaction A runs `delete $c` for a
  `concept` (the delete `delete_concepts_gc` runs) and transaction B inserts a
  `source-link` with that concept as `origin`, both before either commits; no `@card`
  is on `concept plays source-link:origin`. Delete first: B's commit fails with
  `[STC2]` "Transaction uses data a concurrent commit deletes". Link first: A's commit
  fails with `[STC2]` "Transaction deletes data a concurrent commit requires". Either
  way the first commit stands and no edge is left on a deleted concept, so a sync
  racing a cross-process belief write fails rather than orphaning the edge
  (`a_concept_delete_committed_before_a_racing_source_link`,
  `a_source_link_committed_before_a_racing_concept_delete`). Observed on 3.15.0,
  2026-12-12. Re-checked on 3.16.0-rc1, 2026-12-17.
- **A `{ belief }` function return is a set.** A belief with two overlapping currently
  believed `belief-validity` rows is returned once by `believed-at`, whether its body calls
  `holds-at` (a `check`) or inlines the window. Observed on 3.15.0, 2026-11-30.
- **A check-function call in a full scan costs about 3× the inlined window.** Over 10,000
  beliefs (one to three `belief-validity` rows each, one current), best of three, release
  build, 2026-11-30: `believed-at` over `holds-at` took 300 ms against 77 ms for today's body
  (3.9×), and 117 ms (1.5×) with the window inlined; `gate` × 100 took 21 ms against 24 ms
  (0.9×); `select-for-context` took 1.02 s against 1.05 s (1.0×). A predicate called with `$b`
  already bound is cheap; called as the scan's only filter it is not, so `believed-at` and
  `believed-as-of` inline their windows. Observed on 3.15.0.
- **`knowledge-diff` costs about 7× `believed-at`; inlining its windows saves up to half.**
  Over 10,000 beliefs under the shipped schema (one current row each, one or two rows closed
  in system time for two thirds), best of three, release build, 2026-11-30: `believed-at`
  115 ms, `believed-as-of` 157 ms at now and 75 ms at a past system time, and `knowledge-diff`
  0.81-0.91 s whether it returns 6,666 drops, 6,800 additions or nothing. With `held-as-of`
  and `holds-at` inlined into both branches it returns the same rows in 0.43 s (drops), 0.62 s
  (additions) and 0.77 s (nothing): each branch scans the rows its positive window matches, so
  a diff with few matching rows gains most, and an empty diff, where both branches match every
  belief, gains 5-15%. Variables must not repeat across the branches of an `or` when one
  branch binds them only inside a `not` (`[REP44]`). Observed on 3.15.0
  (`shipped_two_axis_reads_over_10k_beliefs`).
- **Several aggregates read in one transaction through query-local functions.** One read
  query can declare `with fun f() -> integer: match …; return count($x);` (or
  `-> datetime: … return max($x);`) per aggregate, then `match let $one = 1;` and a single
  `fetch { "a": f(), "b": g(), … };`. It returns exactly one document even on an empty
  database: `count` gives `0` and `max` gives `null`. A `[ match …; reduce $c = count; ]`
  fetch subquery is refused with `[FER20]` ("no fetch found"). Mem's index watermark
  (`tql::index_watermark_read`) reads this way. Over the 10,000-belief seed of
  `shipped_two_axis_reads_over_10k_beliefs` (19,999 `belief-validity` rows, 9,999 closed) it
  takes 27 ms in release, best of three, against 118 ms for `believed-at(now)`. Observed on
  3.15.0, 2026-12-01.
- **An `or` whose branches both match returns one row.** Variables bound only inside a
  branch are not part of the answer, so a belief that is both team-visible and owned by
  the reader is one row of `{ … } or { … };` (observed on 3.15.0, 2026-12-02, while
  building the belief list; the list still wraps the disjunction in `not { not { … }; }`).
- **Type inference that proves a pattern empty raises an error, not no rows.**
  `$t label concept; $t sub memory-item;` raises `[INF6]`, as does `not { $p is $b; }`
  when `$p`'s possible types can never be `$b`'s. Read the subtypes once
  (`$m label memory-item; $t sub $m;`) and test membership in Rust; compare `iid($p)` with
  `iid($b)` instead of `is`. A fetch of `$x.attr` whose type cannot own `attr` is a type
  error (`[QUA8]`), so a role played by several types needs `$x isa <type>` first
  (`informs-synthesis:retrieval` is played by `execution-episode`, so reading
  `retrieval-method` needs `$re isa retrieval-event`). Observed on 3.15.0, 2026-12-02.
- **Schema introspection through `fetch`.** These forms work in a read transaction:
  `$t label belief; $t plays $r; $rel relates $r; let $rl = label($r);` (roles are
  scoped, `rel:role`, and include roles inherited from supertypes); `$t owns $a`;
  `{ $rel.* }` for every attribute a relation owns; `iid($x)` to tell instances apart;
  `$rel links ($role: $p); $p isa! $pt; let $pl = label($pt);` for players by exact type.
  Two `links` constraints on one relation match different role players, so the belief
  matched by the first is not repeated by the second. Observed on 3.15.0, 2026-12-02.
- **`like` is an unanchored, Unicode-aware regex search** (3.15.0). `$cb like "\\S"` (the
  TypeQL string holds `\S`) matches a value with any non-whitespace character anywhere, and
  treats form feed and no-break space as whitespace, as `str::trim` does: a block of
  `"\n\nx = 1\n"` matches, one of `"   \n\t "`, `"\u{000C}"` or `"\u{00A0}"` does not. The
  playbook listing uses it as its `NON_BLANK` guard
  (`gecko-runtime/tests/playbooks_test.rs::non_blank_like_matches_what_trim_keeps`).
  Re-checked on 3.16.0-rc1, 2026-12-17.
- **`like` takes only a string literal; `contains` takes a bound value and ignores case**
  (3.15.0, observed 2026-12-17). `$i like $p` with `$p` bound fails with `[REP50] Expected a
  string literal as regex`, so a caller's text can reach `like` only by writing it into the
  query. `$i contains $q` accepts a `given`-bound `$q`, matches a substring, and ignores
  case, also outside ASCII (`é` matches `É`). The playbook list's `q` filter relies on it
  (`gecko-runtime/tests/playbooks_test.rs::q_ignores_case_over_id_title_and_description`).
  Re-checked on 3.16.0-rc1, 2026-12-17.
- **String comparison is code-point order** (3.15.0, observed 2026-12-17). A `>=`/`<` range
  from `z/\u{D7FF}` to `z/\u{E000}` keeps `z/\u{D7FF}a` and leaves out `z/\u{10000}`, which
  UTF-16 order would keep. The playbook list's `prefix` filter relies on it
  (`prefix_range_follows_code_point_order`). Re-checked on 3.16.0-rc1, 2026-12-17.
- **An existence guard keeps a multi-valued match to one row** (3.15.0). With
  `not { not { $c has code-block $cb; $cb like …; }; }` and bundle names projected by a fetch
  list subquery, a concept with two code blocks and two bundles yields one document, both
  with and without a `given` preamble (`guards_yield_one_row_per_concept`). Re-checked on
  3.16.0-rc1, 2026-12-17.
- **`sort` works inside a function body** (3.15.0, observed 2026-12-07). `sort $x asc;
  return first $x;` picks deterministically; `held-since` and `held-since-as-of` use it.
- **`select; distinct;` keeps one row per branch of a label disjunction** (3.16.0-rc1,
  observed 2026-12-17). With `$r isa! $rt; let $rl = label($rt); { $rl == "r1"; } or
  { $rl == "r2"; }; select $b; distinct;` over one `$b` linked by an `r1` and an `r2`, two
  rows come back, so `linked_ids` (`mem-gecko/src/reads/linked.rs`) makes its ids distinct
  with `reduce … groupby`.
- **Vector values** (3.16.0-rc1, observed 2026-12-17). An attribute takes
  `value vector(N, "float32")` and must declare an index: without `@index(hnsw:cosine)` the
  schema commit is refused with `[SVL63]`. There is no vector literal (`has emb [0.0, …]` is a
  `TQL03` syntax error), so a vector arrives only through a `given` stage, bound as
  `$v: vector(N, "float32")` and written as `has emb == $v`. A fetch returns it as an array of
  numbers, each `f32` component widened to a double (`0.1f32` reads back as
  `0.10000000149011612`). `cosine_similarity_search(emb, $q, threshold)` refuses a zero-norm
  query vector with `COR33` (`gecko-runtime/tests/vector_value_test.rs`).
  The index follows the data, all observed on 3.16.0-rc1 (2026-12-17):
  - **`update` replaces an indexed vector in place.** `match $x …; update $x has emb ==
    $v;` with a `given` `$v` is accepted; the owner reads back the new vector, a search finds
    it, and a bare search for the old value returns no rows
    (`a_stored_vector_can_be_replaced`). Rebuilds use `update`, not delete + insert.
  - **A deleted vector leaves the index.** After `delete has $e of $x;` the owner has no
    vector and a bare `match let $e, $s in cosine_similarity_search(emb, $q, -1.0);` (no owner
    join) returns no rows (`a_deleted_vector_leaves_the_search`).
  - **A vector attribute can be defined on a populated type.** Defining the attribute and
    `thing owns emb` over existing entities commits; a vector then writes and searches
    (`defining_a_vector_attribute_on_a_populated_type_succeeds`).
  - **Re-applying an identical vector `define` is idempotent.** The second commit succeeds and
    the stored vector still searches (`redefining_an_identical_vector_attribute_is_idempotent`).
