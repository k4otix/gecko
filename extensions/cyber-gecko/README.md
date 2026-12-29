# cyber-gecko

A GECKO domain extension for detection engineering. It imports STIX 2.1 / MITRE
ATT&CK bundles into typed cyber entities, loads a sensor file describing what you
monitor, and gives playbooks the `cyber-gecko` host imports [`claim`](#claim),
[`promote_claim`](#promote_claim), [`disposition`](#disposition),
[`revise_disposition`](#revise_disposition), [`coverage_gaps`](#coverage_gaps),
[`blinded`](#blinded), [`recommend_sources`](#recommend_sources),
[`precision`](#precision) and [`procedures`](#procedures). It compiles in under
the `cyber` feature and is activated with `"cyber"` in `gecko.toml`'s `[extensions] enabled`.
An agent on `gecko-mcp` reaches the same operations as the tools `cyber_claim`,
`cyber_promote_claim`, `cyber_disposition`, `cyber_revise_disposition`,
`cyber_coverage_gaps`, `cyber_blinded`, `cyber_recommend_sources`, `cyber_precision` and
`cyber_procedures` (the writes only with `[mcp] allow_writes`; an agent names no `method`). The [worked example](#worked-example) walks through all of them but the
two revisions and the procedures. The
extension contract it follows is [`extensions/README.md`](../README.md); its caveats
are in [`docs/KNOWN-LIMITATIONS.md`](../../docs/KNOWN-LIMITATIONS.md).

## Importing ATT&CK

```bash
gecko sync-stix enterprise-attack.json --database attack
```

`sync-stix` maps every STIX object to a cyber entity and every modelled relationship
to a typed relation. ATT&CK's detection model (Enterprise v18 or later) arrives as
detection strategies, the analytics that carry them out on each platform, and each
analytic's log-source requirements on data components. A re-import under the same
`--bundle-name` (default `stix-sync`) replaces the previous one, including the
strategy, analytic and requirement links, so a link a later release drops does not
linger.

Import each ATT&CK domain into its own database. Enterprise, Mobile and ICS ship some
of the same STIX objects, so a second domain in the same database is refused:

```bash
gecko sync-stix enterprise-attack.json --database attack
gecko sync-stix mobile-attack.json --database attack-mobile
```

## The sensor file

A YAML file naming the platforms you run and the sensors that watch them:

```yaml
platforms: [Windows, Linux]
sensors:
  - name: windows-edr
    platforms: [Windows]
    log_sources: [WinEventLog:Sysmon, WinEventLog:Security]
  - name: linux-audit
    platforms: [Linux]
    log_sources: [auditd:SYSCALL]
    components: [Command Execution]
```

- `platforms` (required, non-empty): the platforms `blinded` assesses. Spell each as
  ATT&CK spells its analytics' platforms (`Windows`, `Linux`, `macOS`, ...).
- `sensors` (optional list; empty means nothing is collected anywhere). Each entry has:
  - `name` (required): unique in the file, of the form `[A-Za-z0-9._-]+`.
  - `platforms` (required, non-empty): the platforms the sensor runs on. A sensor covers
    a requirement only on a platform it runs on.
  - `log_sources`: the ATT&CK log-source names it collects, such as
    `WinEventLog:Security`.
  - `components`: ATT&CK data-component names it covers as a fallback, for a log source
    you collect under a name ATT&CK does not use.

  A sensor needs at least one of `log_sources` and `components`.

Unknown fields are refused. Names are trimmed and matched case-insensitively, and
otherwise exactly: there are no aliases.

## `gecko sync-sensors`

```bash
gecko sync-sensors sensors.yaml --database attack [--bundle-name sensors]
```

Syncs the file into the database that already holds the ATT&CK import; `--database`
is required. Before syncing the file it refuses:

- a database that does not exist, or holds no ATT&CK detection strategies (sync the
  ATT&CK bundle into it first);
- a `--bundle-name` (default `sensors`) whose bundle holds records other than sensors;
- a platform that matches an ATT&CK analytic platform only ignoring case (`windows`
  for `Windows`);
- a fallback component that does not match exactly one live ATT&CK data component.

After the sync it prints a notice for each log source no live analytic reads, each
sensor platform outside the file's `platforms`, and each declared platform no live
analytic runs on. A re-sync under the same bundle name replaces the previous file. Two
sensor files can share a database under two bundle names; `blinded` reads their union.

## Procedures

A procedure is an OKF document of `type: attack-procedure`. It describes one observable way
to perform an ATT&CK technique. The sample
[`schtasks_create.md`](sample-procedures/procedures/schtasks_create.md) is one:

```yaml
---
type: attack-procedure
title: Scheduled task created with schtasks.exe
description: An adversary runs schtasks.exe to register a task that starts their program again.
techniques: [T1053.005]
platforms: [Windows]
visible_in: [WinEventLog:Sysmon, WinEventLog:Security]
tags: [windows, persistence]
---
```

Sync the sample bundle into the database that holds ATT&CK:

```bash
gecko sync extensions/cyber-gecko/sample-procedures --database attack
```

- `techniques` (required): the ATT&CK ids of the techniques or sub-techniques it is a way to
  perform.
- `platforms` (required): the platforms it runs on, spelled as ATT&CK spells them (`Windows`,
  `macOS`).
- `visible_in` (required): the log sources that can show it, named as the sensor file names
  them, such as `WinEventLog:Sysmon`.

The body says what the adversary does, what it leaves behind, and what varies and does not
matter.

**One procedure or two?** Ask whether a competent hunt could see one of the two ways and miss
the other. If it could, write two procedures. GECKO cannot check this. Two procedures may
share a log source or an event.

A sync checks each procedure against the ATT&CK data and the sensors in the database:

| In the bundle | Result |
| --- | --- |
| A required field is missing, blank or of the wrong shape | Refused |
| A technique id ATT&CK does not have | Refused |
| The database holds no ATT&CK techniques | Refused: name the database that holds them with `--database`, or sync the ATT&CK bundle into this one first |
| A platform ATT&CK spells otherwise, such as `windows` for `Windows` | Refused, as in the sensor file |
| A platform no ATT&CK technique or analytic names | Warned |
| A `visible_in` name no live analytic reads and no sensor collects | Warned |
| A technique ATT&CK has retired | Linked, with a warning that names its replacement when it has one |

A refusal writes no document. The malformed fields of every file are refused together, and once
there are none, everything that the database contradicts. The second kind comes after the
schema is applied, so it leaves a database that did not exist yet created and empty.

`status` is OKF's own field. `draft` marks a procedure nobody has accepted. `deprecated` with
`superseded_by` marks one that was split or replaced. Reads show the status as written.

With cyber not enabled in `gecko.toml`, the same files sync as plain documents. They are typed
again at the next sync with cyber enabled. That sync without cyber gives no warning, and the
procedures leave the list until then. A document that a belief refers to cannot change its type
either way: a sync that would is refused.

Read the procedures with the `cyber_procedures` MCP tool, with
`GET /api/v1/db/{db}/cyber/procedures?technique=T1053.005`, or from a playbook with
`gecko.callExtension("cyber-gecko", "procedures", { technique: "T1053.005" })` (scope
`cyber-gecko:procedures`). Without `technique`, every procedure is listed. A parent's id does
not select its sub-techniques' procedures. An id ATT&CK does not have is `NOT_FOUND`. With
`technique`, `other_ways` is `unknown`: the list holds what was written down, not every way
the technique can be performed.

Each procedure lists the visible claims that name it, strongest first. A claim names a
procedure with its `procedure_id`. With `technique`, the reply also has `unspecified_claims`:
the visible claims on the technique that name no procedure. They do not say which way of
performing it the rule sees.

The reply is `{ "basis", "procedures", "unspecified_claims", "other_ways" }`. The last two are
present only with `technique`. Each procedure has `concept_id`, `title`, `status`, `retired`,
`techniques`, `platforms`, `log_sources` and `claims`. A procedure whose file is gone from its
bundle is `retired`. It is listed only while a claim on it holds, with a null `title` and no
status, techniques, platforms or log sources. Each claim has `definition_changed`, which is
true when the procedure's title, techniques, platforms, log sources or body changed since the
claim named it. A change of status does not set it.

`as_of` and `known_at` read the claims as they held at a world time, and as they were
recorded, as the telemetry map does. The procedures are always as currently synced, and
`basis` says so.

A claim cannot name a draft, a deprecated or a retired procedure. A claim that already names
one can still be promoted without naming it again, and keeps it.

## Worked example

The sample bundle [`sample-bundle/`](sample-bundle/) holds two detections and five playbooks
that take their inputs from `gecko run --args`. It runs against the ATT&CK database:

- `detections/encoded_powershell` detects `T1059.001` (PowerShell);
- `detections/scheduled_task_persistence` detects `T1053.005` (Scheduled Task);
- [`sample-sensors.yaml`](sample-sensors.yaml) declares one Windows sensor that collects Sysmon
  and PowerShell logging, but not the Security log.

**Before you start:**

- Use a `gecko` built with `--features cyber` (the release binaries are), with
  `enabled = ["cyber"]` under `[extensions]` in `gecko.toml`. Without the feature,
  `sync-stix` and `sync-sensors` aren't commands. Without `enabled`, the cyber schema and
  host imports aren't loaded, so the walkthrough fails at its first step.
- Run the commands from a checkout of this repository, at its root: the sample paths are
  relative to it.
- Every command passes `--database attack`. Without it, `gecko run` targets the reserved
  `gecko` database.

The outputs below are from ATT&CK Enterprise **20.1**, shortened with `…`; keys print in sorted
order. The counts differ on other releases.

**1–3. Import ATT&CK, the sensors, the bundle and the procedures.**

```bash
gecko sync-stix enterprise-attack.json --database attack
gecko sync-sensors extensions/cyber-gecko/sample-sensors.yaml --database attack
gecko sync extensions/cyber-gecko/sample-bundle --database attack
gecko sync extensions/cyber-gecko/sample-procedures --database attack
```

**4. Claim both detections.** Each claim is a belief; keep both `belief_id`s. Steps 6 and 9 use
the PowerShell one, and step 8 the scheduled-task one. A playbook run writes as an agent, so
these claims cite no tool result and are recorded as `llm-synthesis`.

```bash
gecko run playbooks/claim_detection --database attack --args '{"logic_id":"detections/encoded_powershell","technique_id":"T1059.001","confidence":0.8}'
gecko run playbooks/claim_detection --database attack --args '{"logic_id":"detections/scheduled_task_persistence","technique_id":"T1053.005","procedure_id":"procedures/schtasks_create","confidence":0.8}'
```

```json
{"belief_id":"mem/bel/01MASAYCF94NRRT2PTGB769K77","logic_id":"detections/encoded_powershell","procedure":null,"technique_id":"T1059.001"}
{"belief_id":"mem/bel/01MASAYCKWWNTS39C3CWFVSM1E","logic_id":"detections/scheduled_task_persistence","procedure":{"concept_id":"procedures/schtasks_create","definition_changed":false,"retired":false,"title":"Scheduled task created with schtasks.exe"},"technique_id":"T1053.005"}
```

A second claim, through `procedures/register_scheduled_task`, would be needed to say that the
rule sees that way too.

**5. Read the coverage.** Both techniques leave `undetected` (706 before the claims, 704
after). The scheduled-task detection is blind, because its analytic reads the Security log
that no sensor collects, so `WinEventLog:Security` is the source to add.

```bash
gecko run playbooks/coverage_report --database attack
```

```json
{
  "blind": ["detections/scheduled_task_persistence"],
  "by_tactic": [
    "…",
    { "attack_id": "TA0002", "live": 66, "undetected": 64 },
    { "attack_id": "TA0003", "live": 113, "undetected": 112 },
    "…"
  ],
  "recommended": ["WinEventLog:Security"],
  "undetected": ["T1001", "T1001.001", "…704 in all"]
}
```

**6. Record a verdict** on an alert from the PowerShell detection, without editing a playbook.
`assumes` names the PowerShell claim from step 4: the verdict takes for granted that the
detection works. `--as-human` makes it the analyst's own verdict, recorded as
`human-assertion`.

```bash
gecko run playbooks/record_verdict --database attack --as-human --args '{"logic_id":"detections/encoded_powershell","verdict":"true-positive","assumes":["<powershell_belief_id>"]}'
```

```json
{"assumes":["mem/bel/01MASAYCF94NRRT2PTGB769K77"],"belief_id":"mem/bel/01MASAYH5NYTHBP9NEP5EAR4QJ","logic_id":"detections/encoded_powershell","verdict":"true-positive"}
```

`assumes` records a `rests-on` edge from the verdict to the claim. `evidence` (a derivation)
also makes a verdict depend on a claim, but `assumes` differs in two ways: it
links two beliefs that both already exist, and it means "assumes", not "was derived from".

**7. Measure its precision** over the last day:

```bash
gecko run playbooks/detection_precision --database attack --args '{"logic_id":"detections/encoded_powershell","window":86400}'
```

```json
{"benign_true":0,"by_entrenchment":[{"benign_true":0,"entrenchment":"user-stated","false_positives":0,"precision":1.0,"true_positives":1}],"false_positives":0,"human_verified":{"benign_true":0,"false_positives":0,"precision":1.0,"true_positives":1},"logic_id":"detections/encoded_powershell","not_human_verified":{"benign_true":0,"false_positives":0,"precision":null,"true_positives":0},"precision":1.0,"true_positives":1,"window_seconds":86400}
```

**8. Withdraw the scheduled-task claim**, using the `belief_id` its claim returned in step 4 (the
second one). `T1053.005` is undetected again (705), and nothing is blind:

```bash
gecko run playbooks/withdraw_claim --database attack --args '{"belief_id":"<scheduled_task_belief_id>","reason":"replaced by a vendor rule"}'
```

```json
{"edge_id":"mem/edge/01MASAYHD0A66Y45FKKCRB3N9J","effective_at":null,"id":"mem/bel/01MASAYCKWWNTS39C3CWFVSM1E","successor":null,"undermined":[],"undermined_more":false}
```

**9. Withdraw the PowerShell claim.** The verdict from step 6 rested on it, so the reply
names the verdict as undermined. Ending a claim reports what it undermines; it never ends it.
`T1059.001` is undetected again (706):

```bash
gecko run playbooks/withdraw_claim --database attack --args '{"belief_id":"<powershell_belief_id>","reason":"the encoding rule misfires"}'
```

```json
{"edge_id":"mem/edge/01MASAYHR1SBZZWWASVZEXH8WS","effective_at":null,"id":"mem/bel/01MASAYCF94NRRT2PTGB769K77","successor":null,"undermined":[{"id":"mem/bel/01MASAYH5NYTHBP9NEP5EAR4QJ","undermined":"refuted"}],"undermined_more":false}
```

## `claim`

A playbook granted the `cyber-gecko:claim` scope calls
`gecko.callExtension("cyber-gecko", "claim", args)`. It asserts that a detection detects a
technique, as a belief with a `technique-detection` edge. `coverage_gaps`, `blinded`
and `recommend_sources` read the claims that hold now and the reading actor may see: those
with `team` visibility, and the actor's own.

| Argument | Type | |
| --- | --- | --- |
| `logic_id` | string | The detection's concept id, such as `detections/encoded_powershell`. |
| `technique_id` | string | An ATT&CK id such as `T1059.001`, not a concept id. |
| `procedure_id` | string | Optional: the concept id of the procedure the detection sees, such as `procedures/schtasks_create`. Without it, the claim does not say which way of performing the technique it covers. |
| `method` | string | How it is known: `human-assertion`, `external-tool` or `llm-synthesis`. A human's run must name it and an agent's must not: [who names the method](#who-names-the-method). |
| `confidence` | number | In `[0.0, 1.0]`, and below `1.0` for `llm-synthesis`. |
| `evidence` | string array | Optional memory ids that back the claim. |
| `visibility` | string | Optional: `private` (the default) or `team`. Anything else is refused. |

Any other argument is refused, naming it.

Both `logic_id` and `technique_id` must already exist in the graph. A retired technique id is
refused, naming its live replacement if it has one.

A `procedure_id` must name a procedure that is not retired, draft or deprecated, and whose
`techniques` list `technique_id` itself. A parent or a sub-technique does not count. The
technique is checked first. A procedure that is not in the graph is `NOT_FOUND`. Any other
unusable procedure is `INVALID_INPUT` on `procedure_id`, and writes nothing.

The reply is `{ "belief_id", "logic_id", "technique_id", "procedure" }`. `procedure` is `null`
when the claim names none. Otherwise it is `{ "concept_id", "title", "retired",
"definition_changed" }`, and `definition_changed` is `false` in this reply.

To withdraw a claim, end its belief from a playbook granted `mem:end`:
`mem.end(belief_id, null, { reason })`. The belief stays in the graph as `retracted`, and the
claim stops counting. The reply's `edge_id` names the ending: `mem.withdraw(edge_id)`, granted
`mem:withdraw`, brings the claim back to every read.

`mem.end` with a successor refuses a claim, since the successor would lack the claim's edge:
revise it with [`promote_claim`](#promote_claim), or end it without one.

### Who names the method

A belief's method gives its entrenchment tier: `human-assertion` is `user-stated`,
`external-tool` is `tool-derived` and `llm-synthesis` is `llm`.

- **An agent's run names none.** The ledger decides: `external-tool` when the evidence cites a
  successful observation of a tool call, `llm-synthesis` otherwise. A `method` argument is
  refused, never ignored.
- **A human's run names it.** `claim` and `promote_claim` require it; `disposition` and
  `revise_disposition` take `human-assertion` when it is absent.

A playbook run is an agent's unless it was started with `--as-human`.

## `promote_claim`

A playbook granted the `cyber-gecko:promote_claim` scope calls
`gecko.callExtension("cyber-gecko", "promote_claim", args)`. It revises a current detection
claim the caller may see at a new method, confidence or visibility. One correction ends the
claim with a successor on its own logic and technique, so the successor keeps the claim's
window and its technique is never swapped for another. The successor rests on each assumption
of the claim that the caller may see, and ending it reports the verdicts that rested on the
claim it replaced.

| Argument | Type | |
| --- | --- | --- |
| `belief_id` | string | The current claim's memory id. |
| `procedure_id` | string | Optional. Naming a procedure for a claim that has none adds it, which narrows the claim. Naming the one the claim has checks it against the present definition, as `claim` does, and clears `definition_changed`. Naming another one is refused. Absent keeps the claim's procedure, if it has one. |
| `method` | string | As for `claim`. |
| `confidence` | number | In `[0.0, 1.0]`, and below `1.0` for `llm-synthesis`. |
| `evidence` | string array | Optional memory ids that back the revision. |
| `visibility` | string | Optional: `private` or `team`. When absent, the revision keeps the claim's visibility. A `team` claim cannot become `private`. |
| `reason` | string | Required and non-blank: why the claim is revised, recorded on the ending. |

Any other argument is refused, naming it.

The reply is `{ "belief_id", "logic_id", "technique_id", "replaced", "edge_id", "procedure",
"undermined", "undermined_more" }`: the successor, the claim's logic and live ATT&CK id, the
claim it replaced, and the ending. `procedure` is the procedure the successor names, shaped as
`claim`'s reply shapes it, or `null`. A revision cannot be withdrawn, since its successor
carries the claim's edge: revise the successor instead.

`undermined` lists the visible beliefs that rested on the claim and not on its successor, each
as `{ "id", "undermined" }`. `undermined_more` is `true` when there are more than are listed.
The list is `[]` unless the promotion added a procedure, which narrows the claim. If the read
fails after the write, which still stands, `undermined` is `null` and `undermined_error` says
why.

- A belief that is absent, not visible to the caller, or not a detection claim is refused as
  not found.
- A claim whose technique is no longer live is refused, naming its live replacements when it
  has any; claim a replacement and end this claim, unless it already has an ending.
- A claim with an ending in force, also one still to come, is refused, naming the ending. If the
  ending only retracts it, `mem.withdraw` with the ending's id brings it back. If a revision
  replaced it, the refusal names the successor to revise.
- A successor whose tier would be below the claim's is refused as an entrenchment violation,
  and so is an agent's revision of a `user-stated` claim.

## `disposition`

A playbook granted the `cyber-gecko:disposition` scope calls
`gecko.callExtension("cyber-gecko", "disposition", args)`. It records an analyst's verdict on
an alert from a detection, as a belief with an `alert-disposition` edge that `precision`
counts for every actor who may see it.

| Argument | Type | |
| --- | --- | --- |
| `logic_id` | string | The detection's concept id; it must exist in the graph. |
| `verdict` | string | `true-positive`, `false-positive` or `benign-true`. |
| `evidence` | string array | Optional memory ids, such as alert references, that back the verdict. |
| `method` | string | Optional in a human's run, where it is `human-assertion` when absent; refused in an agent's: [who names the method](#who-names-the-method). |
| `visibility` | string | Optional: `private` (the default) or `team`. Anything else is refused. |

Any other argument is refused, naming it.

The reply is `{ "belief_id", "logic_id", "verdict" }`.

`mem.end` with a successor refuses a verdict, since the successor would lack the verdict's
edge: revise it with [`revise_disposition`](#revise_disposition), or end it without one.

## `revise_disposition`

A playbook granted the `cyber-gecko:revise_disposition` scope calls
`gecko.callExtension("cyber-gecko", "revise_disposition", args)`. It revises a current verdict
the caller may see. One correction ends it with a successor on the verdict's own logic, so the
successor keeps the verdict's window and stays in its `precision` window. A revision
to the same verdict is allowed: it re-records it at a different tier or visibility. The
successor also rests on each `rests-on` assumption of the old verdict that the caller may see;
one the caller may not see is left out without a notice.

| Argument | Type | |
| --- | --- | --- |
| `belief_id` | string | The current verdict's memory id. |
| `verdict` | string | `true-positive`, `false-positive` or `benign-true`. |
| `method` | string | Optional in a human's run, where it is `human-assertion` when absent; refused in an agent's: [who names the method](#who-names-the-method). |
| `evidence` | string array | Optional memory ids that back the revision. |
| `visibility` | string | Optional: `private` or `team`. When absent, the revision keeps the verdict's visibility. A `team` verdict cannot become `private`. |
| `reason` | string | Required and non-blank: why the verdict is revised, recorded on the ending. |

Any other argument is refused, naming it.

The reply is `{ "belief_id", "logic_id", "verdict", "replaced", "edge_id" }`: the successor,
its logic, the new verdict, the verdict it replaced, and the ending.

- A belief that is absent, not visible to the caller, or not a verdict is refused as not
  found.
- A verdict with an ending in force, also one still to come, is refused, naming the ending. If the
  ending only retracts it, `mem.withdraw` with the ending's id brings it back. If a revision
  replaced it, the refusal names the successor to revise.
- A successor whose tier would be below the verdict's is refused as an entrenchment
  violation, and so is an agent's revision of a `user-stated` verdict.

## `coverage_gaps`

A playbook granted the `cyber-gecko:coverage_gaps` scope calls
`gecko.callExtension("cyber-gecko", "coverage_gaps", {})`. It takes no arguments; any
argument is refused. It lists the live techniques that no visible claim holding now covers, and
groups them by live tactic:

```json
{
  "undetected_techniques": [
    { "concept_id": "…", "attack_id": "T1059", "tactics": ["TA0002"],
      "sub_techniques": { "claimed": 1, "total": 3 } }
  ],
  "by_tactic": [
    { "attack_id": "TA0002", "concept_id": "…", "shortname": "execution", "name": "Execution",
      "live": 12, "undetected": 2, "techniques": ["T1059", "T1059.001"] }
  ]
}
```

- **`live` and `undetected`.** `live` counts the tactic's live techniques, parents and
  sub-techniques alike. `undetected` counts how many of them are gaps, and `techniques` lists
  those gaps by ATT&CK id.
- **Which tactics appear.** A fully covered tactic stays, with `undetected: 0`. A tactic with no
  live technique is absent.
- **Liveness.** Retired, revoked and deprecated techniques and tactics are left out
  everywhere, though they keep their tactic edges.
- **Ordering.** Every list is sorted by ATT&CK id. In `undetected_techniques`, a technique
  without an ATT&CK id comes last, ordered by concept id.
- **Missing values.** A tactic without a title has `name: null`, and a gap technique with no
  live tactic has `tactics: []`.

## `blinded`

A playbook granted the `cyber-gecko:blinded` scope calls
`gecko.callExtension("cyber-gecko", "blinded", {})`. It takes no arguments; any argument is
refused. For every visible claim holding now and every platform a sensor file declares, it
looks at the claimed technique's live analytics on that platform:

- **covered**: at least one analytic can run, because it has requirements and a live
  sensor on that platform collects each requirement's log source or covers its data
  component. When a platform has several analytics, any one that can run covers it.
- **blind**: analytics exist there but none can run.
- **unassessed**: ATT&CK gives no live analytic there, or the technique is retired,
  revoked or deprecated.

The report lists each claim with a blind or unassessed platform. Each blind platform
has one entry per analytic there, with the log sources it lacks and the data
components each would serve (`no_log_sources` is true for an analytic that names
none). `stale_sensor_components` lists sensors' fallback components that match no live
data component.

```json
{
  "blinded_detections": [
    {
      "concept_id": "playbooks/detect-t1059",
      "technique": "T1059",
      "technique_concept_id": "stix/attack-pattern/...",
      "blind_platforms": [
        {
          "platform": "Linux",
          "analytic": "AN0002",
          "no_log_sources": false,
          "missing": [
            { "log_source": "linux:syslog", "data_components": ["Command Execution"] }
          ]
        }
      ],
      "unassessed_platforms": ["macOS"]
    }
  ],
  "stale_sensor_components": [
    { "sensor": "linux-audit", "component": "Old Component" }
  ]
}
```

`blinded` returns an error, never an empty report, when no sensor file is synced or
the graph holds no current ATT&CK detection data (sync or re-sync the ATT&CK bundle).

## `recommend_sources`

A playbook granted the `cyber-gecko:recommend_sources` scope calls
`gecko.callExtension("cyber-gecko", "recommend_sources", {})`. It takes no arguments; any
argument is refused. It turns `blinded`'s
blind platforms into an ordered list of ATT&CK log sources to start collecting. Each
step adds one analytic's remaining missing log sources on one platform: the step that
unblinds the most (claim, platform) pairs per new log source, ties going to the step
that unblinds more, then to the smaller platform and keys. A later step counts only the
sources earlier steps have not already added. `cumulative_unblinded` is the running
count of (claim, platform) pairs that can run once every step so far is in place.

Claims no log source can fix are listed under `unfixable`: `no-requirements` when every
live analytic on that platform names no live log source, and `no-analytic` when the
platform is unassessed (no live analytic there, or the technique is retired, revoked or
deprecated).

```json
{
  "steps": [
    {
      "platform": "Windows",
      "add": [
        { "log_source": "WinEventLog:Security", "key": "wineventlog:security",
          "channels": ["EventCode=4103", "EventCode=4688"] }
      ],
      "unblinds": [
        { "concept_id": "playbooks/detect-t1059", "technique": "T1059",
          "technique_concept_id": "stix/attack-pattern/..." }
      ],
      "cumulative_unblinded": 1
    }
  ],
  "unfixable": [
    { "concept_id": "playbooks/detect-t1059", "technique": "T1059",
      "technique_concept_id": "stix/attack-pattern/...", "platform": "macOS",
      "reason": "no-requirements" }
  ]
}
```

`channels` lists every channel ATT&CK names for that log source on that platform,
across all blind claims, since each source is recommended once, in the first step that
needs it. The list recommends log sources only, never a fallback data component, and
errors on the same graphs as `blinded`.

## `precision`

A playbook granted the `cyber-gecko:precision` scope calls
`gecko.callExtension("cyber-gecko", "precision", args)`. It counts the verdicts recorded on a
detection over a trailing window.

| Argument | Type | |
| --- | --- | --- |
| `logic_id` | string | The detection's concept id. |
| `window` | integer | The window in seconds: an integer from 1 to 3155760000 (100 years). A whole number written as a float, such as `3600.0`, counts. |

Any other argument is refused, naming it.

```json
{ "logic_id": "detections/encoded_powershell", "window_seconds": 86400,
  "true_positives": 1, "false_positives": 1, "benign_true": 1, "precision": 0.5,
  "human_verified":
    { "true_positives": 1, "false_positives": 0, "benign_true": 0, "precision": 1.0 },
  "not_human_verified":
    { "true_positives": 0, "false_positives": 1, "benign_true": 1, "precision": 0.0 },
  "by_entrenchment": [
    { "entrenchment": "user-stated", "true_positives": 1, "false_positives": 0,
      "benign_true": 0, "precision": 1.0 },
    { "entrenchment": "llm", "true_positives": 0, "false_positives": 1,
      "benign_true": 1, "precision": 0.0 } ] }
```

`precision` is true positives over true plus false positives, and `null` when both counts
are 0. `benign-true` verdicts are counted in `benign_true` but kept out of the denominator.

The counts are split twice, and each split sums to the totals:

- `human_verified` counts the verdicts whose belief is `user-stated`, an analyst's own;
  `not_human_verified` counts every other verdict.
- `by_entrenchment` has one row per tier holding a verdict, strongest first. Each row has the
  same four counts.

It errors when `logic_id` is missing or not a string, and when `window` is missing or not a
whole number from 1 to 3155760000. It does not check that `logic_id` names a detection in the
graph: an unknown or misspelled id has no verdicts, so it returns zero counts and
`precision: null`.
