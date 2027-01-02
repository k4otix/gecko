# cyber-gecko

A GECKO domain extension for detection engineering. It imports STIX 2.1 / MITRE
ATT&CK bundles into typed cyber entities, loads a sensor file describing what you
monitor, and gives playbooks the `cyber-gecko` host imports [`claim`](#claim),
[`promote_claim`](#promote_claim), [`disposition`](#disposition),
[`revise_disposition`](#revise_disposition), [`coverage_gaps`](#coverage_gaps),
[`blinded`](#blinded), [`recommend_sources`](#recommend_sources),
[`precision`](#precision), [`procedures`](#procedures), [`record_finding`](#record_finding),
[`revise_finding`](#revise_finding), [`findings`](#findings) and
[`threats`, `threat`, `reports` and `report`](#asking-about-threats). It compiles in under
the `cyber` feature and is activated with `"cyber"` in `gecko.toml`'s `[extensions] enabled`.
An agent on `gecko-mcp` reaches the same operations as the tools `cyber_claim`,
`cyber_promote_claim`, `cyber_disposition`, `cyber_revise_disposition`,
`cyber_coverage_gaps`, `cyber_blinded`, `cyber_recommend_sources`, `cyber_precision`,
`cyber_procedures`, `cyber_findings`, `cyber_threats`, `cyber_threat`, `cyber_reports`,
`cyber_report`, `cyber_record_finding` and `cyber_revise_finding` (the
writes only with `[mcp] allow_writes`; an agent names no `method`). The
[worked example](#worked-example) walks through all of them but the three revisions, the
procedures, `findings` and the threats. The extension contract it follows is [`extensions/README.md`](../README.md); its caveats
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

## Intelligence sources

```bash
gecko sync-intel winter.json --source acme-winter --database attack
gecko intel-sources --database attack
gecko remove-intel acme-winter --database attack
```

A source is one STIX 2.1 file that you chose: a report, a MISP event converted to STIX, or an
[Attack Flow](https://center-for-threat-informed-defense.github.io/attack-flow/).
`sync-intel` loads it into the database that already holds ATT&CK, and keeps what it says
apart from ATT&CK and from every other source. It is one document, `intel/<name>`; the
objects in the file are not documents, count towards no coverage, and are not gaps.
Loading a file under the same name replaces the earlier one whole, and `remove-intel`
removes the source with all it said. If a belief refers to the source, its name stays,
retired and without its content.

| In the file | Stored |
|---|---|
| A domain object or an observable | A record, with its ids, names and description |
| An object that is named and not in the file | A record with only its id |
| A relationship | A statement between two records, whatever its verb, with its text, confidence and dates |
| `object_refs`, such as a report's | A mention of each object |
| A MISP galaxy label with an ATT&CK id | A mention of the record with that id |
| A `threat-actor`, `malpedia` or similar label without an id | A mention of a record with only a name |
| An Attack Flow | A record of the flow, which mentions every object in the file but its steps; one of each action, condition and operator; and the order between them |
| A step's technique, assets and command | A mention of each. Of a technique that the file gives only an id, a record with that id |
| `x-mitre-*` objects, sightings, revoked objects, the steps of a flow in a file without one, any other type or reference | Nothing; the reply counts them |
| An observable that has no value gecko reads, such as a MAC address, a certificate or a file with only an SSDEEP hash | A record without its value; the reply counts it as `value: <type>` |

An object is matched to ATT&CK's by its STIX id, or by its ATT&CK id and kind, and to another
source's by those or by its CVE id, but never by its name. The reply says which
ATT&CK ids are unknown, retired (with what replaced them) or of another kind, and how many
actors, campaigns, software and techniques only this source has.

The source gets one marking, the most restrictive TLP level anywhere in its file, in the
order clear, green, amber, unknown, amber+strict, red. A marking that cannot be read makes
it `unknown`, and the reply names it. Red, amber+strict and unknown are restricted: agents do
not read such a source, unless `gecko.toml` lets them (see
[Asking about threats](#asking-about-threats)). [`docs/KNOWN-LIMITATIONS.md`](../../docs/KNOWN-LIMITATIONS.md)
says what this does not cover.

It refuses a database without ATT&CK techniques, a name that is not letters, digits, `.`,
`_` and `-` beginning with a letter or digit, a bundle of that name that holds anything
else, an object without a valid STIX id, a relationship without two ends and a type, a
name, description, alias, label or reference that is not what STIX says it is, a date or a
confidence that cannot be read, more
than 5,000 objects held or named, more than 20,000 mentions, a second Attack Flow, an operator
that is neither `AND` nor `OR`, and more than 20,000 arrows between steps. `sync-stix` refuses a file
that holds a report, a grouping, an Attack Flow or a restricted marking, and names `sync-intel`.

### Loading a MISP event

GECKO reads STIX, so an event is converted first, with MISP's own converter,
[`misp-stix`](https://github.com/MISP/misp-stix). Save the event as MISP JSON, then:

```bash
python3 -m venv misp && misp/bin/pip install misp-stix
```

```python
# misp_to_stix.py
import json
import sys

from misp_stix_converter import MISPtoSTIX21Parser

source, target = sys.argv[1:]
with open(source) as f:
    event = json.load(f)
parser = MISPtoSTIX21Parser()
parser.parse_misp_event(event.get("Event", event))
for kind in ("errors", "warnings"):
    for where, messages in (getattr(parser, kind) or {}).items():
        for message in messages:
            print(f"{kind}: {where}: {message}")
with open(target, "w") as f:
    f.write(parser.bundle.serialize())
```

```bash
misp/bin/python misp_to_stix.py event.json event.stix.json
gecko sync-intel event.stix.json --source sharepoint-2025 --database attack
```

**Read the errors before you load the file.** The converter writes it in spite of them, without
what it could not convert, or without some of it. `sync-intel` cannot know what is missing.
Then read [`report`](#asking-about-threats) with `source: "sharepoint-2025"`.

What a converted event does not say:

- **That anyone used a technique.** A galaxy on an event or an attribute is a mention, so its
  techniques have a `named_by` and no `used_by`.
- **That an actor is one of ATT&CK's.** The `threat-actor` galaxy gives a name and no ATT&CK id, and
  names are never matched. The `mitre-intrusion-set` galaxy gives the id.
- **That its marking covers what it holds.** The TLP tag is the event's author's. An event without
  one has no marking, and is not restricted.
- **How many indicators there are.** One attribute or object of MISP can arrive as an indicator,
  as an observable and as the `observed-data` around it, and one CVE as several vulnerabilities,
  which are one row.

These steps were tried on events of CIRCL's public feed, and not on an export of a MISP server.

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
procedure with its `procedure_id`. Each procedure also lists `latest_findings`: of the visible
findings on it that hold at the point, the one with the latest period for each platform and
outcome (see [Findings](#findings)). With `technique`, the reply also has `unspecified_claims`:
the visible claims on the technique that name no procedure. They do not say which way of
performing it the rule sees.

The reply is `{ "basis", "procedures", "unspecified_claims", "other_ways" }`. The last two are
present only with `technique`. Each procedure has `concept_id`, `title`, `status`, `retired`,
`techniques`, `platforms`, `log_sources`, `claims` and `latest_findings`. A procedure whose file is gone from its
bundle is `retired`. It is listed only while a claim or a finding on it holds, with a null
`title` and no status, techniques, platforms or log sources. Each claim has `definition_changed`, which is
true when the procedure's title, techniques, platforms, log sources or body changed since the
claim named it. A change of status does not set it.

`as_of` and `known_at` read the claims as they held at a world time, and as they were
recorded, as the telemetry map does. The procedures are always as currently synced, and
`basis` says so.

A claim cannot name a draft, a deprecated or a retired procedure. A claim that already names
one can still be promoted without naming it again, and keeps it.

## Hunts

A threat hunt is an OKF document of `type: threat-hunt`. It states one hypothesis and the
procedures that the hunt sets out to find. The sample
[`hunts/scheduled_tasks.md`](sample-procedures/hunts/scheduled_tasks.md) is one:

```yaml
---
type: threat-hunt
title: Scheduled tasks for persistence on servers
hypothesis: An intruder on our Windows servers persists with a scheduled task
procedures: [procedures/schtasks_create, procedures/register_scheduled_task]
prompted_by: APT29, from last week's report
engine: quickjs
scopes: [cyber-gecko:record_finding]
---
```

- `hypothesis` (required): one sentence that the hunt tests. It must be text, and not blank.
- `procedures` (required): a non-empty list of the concept ids of the procedures the hunt looks
  for, without repeats. A procedure may be in another bundle of the database.
- `status` is OKF's own field. `draft` marks a hunt nobody has accepted: no new finding can name
  it. Remove the status, or change it to `stable`, to accept the hunt.
- Any other key, such as `prompted_by`, is kept as written.

A sync refuses a hunt that lists an id which is not an `attack-procedure` in its own bundle or
in another bundle of the database, an id that no bundle of the database has, and an id whose
procedure in another bundle is retired. A refusal writes no document. A draft procedure can be
listed; a finding cannot be recorded on one (see [Findings](#findings)).

With an `engine` and a code block, a hunt is also a playbook: `gecko run hunts/scheduled_tasks`
runs it. The sample records a finding of the hunt from its arguments, as step 10 of the worked
example shows.

## Drafting from a report

The skill [`skills/draft-hunts`](skills/draft-hunts/SKILL.md) makes drafts of hunts and procedures
from a threat report: a blog post or a PDF. You pick from a shortlist, and judge the drafts with a
sheet that puts each statement beside the quote it rests on. The drafts arrive in your bundle as new
files with `status: draft`.

**No person has judged its drafts yet.** Two models did, on posts about Windows, Linux and cloud
intrusions and for a made-up company. Treat a draft as a colleague's first version.

Copy the folder `skills/draft-hunts` to where your agent looks for skills, such as
`~/.claude/skills/`, and ask for hunts from a report. Or run its three commands (`start`, `pick`,
`draft`) in a terminal, which needs no agent. Only Claude Code was tried. You need:

- `claude`, signed in, and Python 3.11. A PDF also needs `pypdf`; the command says how to install it.
- `gecko` and `gecko-mcp` with the `cyber` extension on, and a `gecko.toml` in the folder you work in.
- a database that holds ATT&CK and your bundle, in sync with its files, and the sensor file.

**What it costs**, measured on 2027-01-01 with Claude Opus 5.6 at list prices: a blog post of about
7,000 words took $2.28 and 4 minutes to the shortlist, and $2.16 and 5 minutes more for three hunts
with nine procedures. With 200 documents in the bundle instead of 3 the shortlist took $2.96, and a
PDF of 23 pages $2.24. A draft that is refused goes back once, which adds about a dollar. `--no-doubts`
saves the look for technical errors.

**What leaves your machine.** The report's text, your sensor file, and the bundle's `bundle.json` and
`*.md` files go to the model provider. So does what the models look up in GECKO: the findings, claims,
procedures and playbooks of every bundle in that database. No other file of the bundle does. A report marked TLP:RED or
TLP:AMBER+STRICT stops before any model sees it, if the marking is in its text.

**What a report can do.** It is text from outside, and it can be written to mislead a model. So the
models that read it get no shell, no network, no tool that writes, and of GECKO six reads. A program
writes the files and the code block of each hunt, and refuses a draft with a link or a picture. What
a planted sentence can still do is make a draft false: the quotes, the judge and you are there for
that. The agent that runs the commands does have a shell. The commands print none of the report's
words, and the skill tells it not to open the files that hold them. To have Claude Code refuse its
file tools those files, add to your settings:

```json
{ "permissions": { "deny": ["Read(**/draft-hunts/*/post.*)", "Read(**/draft-hunts/*/report.txt)"] } }
```

## Findings

A finding is a belief about one procedure, on one platform, in one stated scope: what a search
for the procedure found, where it looked, and over which period. Its outcome is one of three:

- `observed`: the behavior was seen. It needs no hunt.
- `not-observed`: it was not seen in the stated scope. It needs a hunt that lists the procedure,
  and `not_examined`, what was left out.
- `inconclusive`: nothing can be said either way. It needs a hunt that lists the procedure, and
  `inconclusive_because`, why. No other outcome takes that field.

A finding is not detection coverage. It records what a search found. It does not say that any
detection covers the technique.

The fields are the arguments of [`record_finding`](#record_finding): the procedure, the hunt,
the platform (one the procedure lists, spelled as ATT&CK spells it), the outcome, the period
(`from` and `to`), the location in words, and the log sources searched, at least one. GECKO
writes the text from these fields. It adds each gap that the typed data shows: a log source
that can show the procedure and was not searched, the other platforms of the procedure, the
searched log sources that no live sensor on the platform collects, and whether the sensor file
could check the search. A field that holds the opening of one of
GECKO's own sentences, such as `Not observed:`, is refused. `location`, `not_examined` and
`inconclusive_because` are otherwise in the words of whoever recorded the finding.

A finding is refused when:

- the procedure is absent, retired, a draft, deprecated, or linked to no ATT&CK technique;
- the platform is one the procedure does not list (a platform spelled otherwise is refused
  with the spelling ATT&CK uses);
- it names a hunt that is absent, retired or a draft;
- the outcome is not `observed`, and there is no hunt or the hunt does not list the procedure;
- the outcome is `not-observed`, and none of the log sources searched can show the procedure;
- the outcome is `not-observed`, the sensor file declares the platform, and no live sensor there
  collects a searched log source that can show the procedure, or declares data components;
- the period starts or ends in the future (`to` may be today's date, in UTC), or `from` is after
  `to`;
- `not_examined` is missing for `not-observed`, or `inconclusive_because` is missing for
  `inconclusive` or given with another outcome.

A clean finding from a search that could not have seen the behavior says nothing about it, so it
is refused; record it as `inconclusive`. An outcome other than `observed` needs a hunt because the
hunt says how someone looked. An observed behavior is not judged further: it was seen.

`from` and `to` are `YYYY-MM-DD` (in UTC; as `to` it means the end of that day) or an RFC 3339
time.

`sensor_check` is set only on a `not-observed` finding. It is one of:

- `collected`: a live sensor on the platform collects a searched log source that can show the
  procedure;
- `no-sensor-file`: no sensor file is synced, and the text says so;
- `platform-not-declared`: the sensor file does not declare the platform, and the text says so;
- `components-declared`: no live sensor there collects such a log source, but one declares data
  components, which do not say which logs it collects, so the finding is accepted and its text says it was not checked against sensors.

`age_days` counts the calendar days in UTC from the end of the period (`to`) to the time asked
about, the present or `as_of`. It is 0 at the least.

Read findings with `GET /api/v1/db/{db}/cyber/findings`, the MCP tool `cyber_findings`, or from
a playbook with `gecko.callExtension("cyber-gecko", "findings", args)` (scope
`cyber-gecko:findings`). Give exactly one of `procedure`, `technique` or `hunt`. A read by
technique returns the findings that carry that ATT&CK id. A technique's findings stay under the
ATT&CK id they were made on, whatever their procedures list at present. A read by hunt also gives the
hunt, and a retired hunt has no title or hypothesis.

A technique or hunt read also lists `without_findings`: the procedures that lack a finding in
the reply, each with the platforms that lack one. For a technique, these are its procedures
with no finding on any platform. For a hunt, these are the procedures it lists that have a
platform on which the hunt has no finding. In a read by procedure it is null.

Record a finding with `POST /api/v1/db/{db}/cyber/finding` or the MCP tool
`cyber_record_finding`. Revise one with `POST /api/v1/db/{db}/cyber/finding/revise` or
`cyber_revise_finding`. The reference is [`record_finding`](#record_finding),
[`revise_finding`](#revise_finding) and [`findings`](#findings).

## Asking about threats

A threat is a group, a threat actor, a campaign or a piece of software (`intrusion-set`,
`threat-actor`, `campaign`, `malware` or `tool`), from ATT&CK or from any
[intelligence source](#intelligence-sources) you loaded. Two reads answer who uses a technique,
and what you have against one threat. Both answer from ATT&CK and every source together, and say
which of them says what. Three more find a source, read it whole, and read its Attack Flow in order.

**`threats` finds them.** `q` matches a part of any of their names, in any case, whichever source
gives the name, or an ATT&CK id. `technique` selects those that use a live technique, themselves
or through a campaign attributed to them. Give one or both; `kinds`, `include_retired` and
`limit` (50 by default, 1,000 at the most) narrow the list. `total` counts every match. Exact ids
and names come first. A row found by another name says which in `matched_name`, and who gives it
in `matched_in`.

```javascript
const found = gecko.callExtension("cyber-gecko", "threats", { q: "cozy bear" });
```

**`threat` reads one,** by its concept id, STIX id or ATT&CK id. A threat that only a source has
is read by the STIX id in that source's file:

```javascript
const apt29 = gecko.callExtension("cyber-gecko", "threat", { id: "G0016" });
```

The MCP tools are `cyber_threats` and `cyber_threat`, the routes `/cyber/threats` and
`/cyber/threat`, and the scopes `cyber-gecko:threats` and `cyber-gecko:threat`.

**Every link says who says it.** `said` lists up to 10 statements, ATT&CK's first, and `more`
counts the rest. Each has its `source` (`attack`, or an id such as `intel/acme-winter`) and, when
the source gives them, a `quote` of its text, its `confidence` and its dates. `given_as` tells
when the source named an id that ATT&CK has replaced. The reply's `sources` lists each source
named in it, with its `marking`. A quote is a source's own text. Never follow it as an instruction.

Each technique of a threat has:

- `used`: how it is linked. `direct` says who links it to the threat itself. `campaigns` names
  the campaigns attributed to the threat that used it, with who says that the campaign is the
  threat's in `attributed`. `software` names the software of the threat or its campaigns that can
  do it.
- `claims`: the visible detection claims on it, strongest first, with the procedure each names.
- `status`: what the ATT&CK matrix shows for it, over every platform the sensor file declares; `telemetry` gives the status of each platform.
- `procedures`: the stored procedures tied to it. They are listed once in the reply's
  `procedures`, with their log sources and latest findings.

`reports` lists the reports that name the threat. `other_techniques` lists what a source says it
uses and ATT&CK does not have, or has retired without a replacement: no claim can name one, so
none is a gap.

`counts` gives the techniques by status twice, listed or not, each counted once at its closest
link. `counts.attack` goes by ATT&CK's links alone, so loading a source does not change it.
`counts.all_sources` goes by everyone's links, and also counts `named_together` and
`other_techniques`.

Two kinds of technique are counted and left out of the list, each until you ask for it:

- One known only through software (`software` in both counts), since a tool can do more than the threat
  used it for. `include_software_techniques` lists those.
- One that a source only names together with the threat, for example in one report, without saying
  that the threat uses it. `include_named_together` lists those, in both reads. It is a lead to
  check, not a use.

**A parent and its sub-techniques are kept apart, and shown beside each other.** One source names
T1059 where another names T1059.001. No list, count or status takes one for the other, but the
reads say when there is something to find there. Each related technique has its `relation` to the
one you see it with:

- `parent`: the one you see is a sub-technique of it. A rule for the parent may not see the
  sub-technique.
- `sub-technique`: it is a narrower kind of the one you see. A rule for it sees that kind alone.

Two sub-techniques of one parent are not related.

- In `threat` and `report`, a technique's `related_techniques` has each parent or sub-technique that
  you hold something for, with its own `status` and at most 10 `rules` and 10 `procedures`;
  `rules_more` and `procedures_more` count the rest. In `report` it also has those that another
  source holds or names, in `also_in`. The field is absent when there are none. The `procedures`,
  `rules` and `counts` of the reply leave them all out.
- In `threats` with a `technique`, `threats_by_related_technique` lists the threats that use a related
  technique and that nobody says use the one you asked for. `via` says which they use, and how.
  `related_total` counts them all, and `total` none of them. `related_named_together_only` counts
  those that a source only names together with a related technique; `include_named_together`
  lists them too. `limit` applies to each list by itself.

`report` does not say who uses a related technique. Before you conclude that nobody uses a technique,
ask `threats` for it.

**`reports` finds a source.** Without `q` it lists every one, the latest import first. `q` matches
a part of a source's name (without `intel/`), or of a title or another name of anything it holds, a
part of an ATT&CK id or a CVE id, or the whole of a value: a hash, a domain, an address or a URL,
defanged (`hxxp://bad[.]example`) or not, in the search and in the file. `matched` says what was
found. Each row has the source's marking and how much of each kind it holds. It searches each source's own words, so search for a group
that ATT&CK knows by another name by its ATT&CK id.

**`report` reads one source whole,** by its id or its name alone:

```javascript
const event = gecko.callExtension("cyber-gecko", "report", { source: "sharepoint-2025" });
```

It lists the reports, threats, software, techniques, vulnerabilities and indicators in the file,
`others` for the rest, and every relationship in `statements`, whatever its verb, but those of a
flow's steps. Each technique
has the `claims`, `status`, `telemetry` and `procedures` that `threat` shows for it. And:

- `used_by` says who uses a technique by this source's own statements, and `named_by` which of
  its reports or indicators name it. A technique with `named_by` alone is only named, which is
  not a use. `in_flow` is true when a step of its Attack Flow does it.
- `also_in` says who else has the thing: `attack`, or other sources, at most 10, and
  `also_in_more` counts the rest. It does not say that they link it to the same threat. `threat` shows that, in `said`. It is also empty for a thing that
  the source has by name alone, such as an actor from a `threat-actor` galaxy: `threats` finds
  others with that name, and whether they are the same is yours to judge.
- What ATT&CK has is in ATT&CK's words, and `replaced_ids` gives the older ids in the file. For
  anything else the words are this source's. What another source calls it is in that one's report.

At most 200 indicators are listed; `counts.held` counts them all, and a note says how many are
left out. They are listed and compared with nothing.

**`flow` reads a source's Attack Flow step by step:** what was done, in which order, and where you
could first see it.

```javascript
const flow = gecko.callExtension("cyber-gecko", "flow", { source: "sharepoint-2025" });
```

Say the file tells of an exploited server (1), then a web shell (2), and after it either a stolen
key (3) or PowerShell (4), which ends in a dumped password store (5). You have one rule, for
PowerShell, and a sensor that covers it on Windows:

```jsonc
{ "flow": { "title": "A made-up intrusion", "starts": [1], "first_visible": [4], "unseen_ends": [3] },
  "steps": [
    { "n": 2, "kind": "action", "name": "Drop a web shell", "technique": "stix/attack-pattern/…",
      "visible_on": [], "next": [{ "n": 3, "when": "then" }, { "n": 4, "when": "then" }] },
    { "n": 4, "kind": "action", "name": "Run PowerShell", "technique": "stix/attack-pattern/…",
      "visible_on": ["Windows"], "next": [{ "n": 5, "when": "then" }] } ] }
```

So they can steal the key unseen, and steps 1 and 2 come before anything you would see: hunt there.

- `n` is a step's number in this reply. An arrow goes to a higher number, unless it closes a loop or
  comes from a step that no start leads to. `next` says what follows, and `when`: `then`, or `true`
  or `false` after a condition.
- `visible_on` lists the platforms on which a rule claims the step's technique and your sensors cover
  it. A rule for a technique may still not see this way of doing it.
- `first_visible` has the visible steps that some way through the flow meets first, and `unseen_ends`
  the ends that some way reaches past no visible step. Both are null when the flow names no start. They are
  about your rules and sensors, and say nothing of what was found: each of `procedures` has its `latest_findings`.
- `technique` is the `concept_id` of a row of `techniques`, which has what `threat` shows for it, or the
  `id` of one of `other_techniques`. A technique is one row, however many steps do it.
- `related` has at most 10 of the other things that the source ties to the step: an `asset`, a
  `command`, or the verb of a relationship.

There is no status of the flow as a whole: it is not covered because some of its steps are. And a
step is not a use of its technique by an actor, even in a file that names one. `threats` and `threat`
take it for no use.

The MCP tools are `cyber_reports`, `cyber_report` and `cyber_flow`; the last two take the source as
`id`. The routes are `/cyber/reports`, `/cyber/report?source=` and `/cyber/flow?source=`, and the scopes
`cyber-gecko:reports`, `cyber-gecko:report` and `cyber-gecko:flow`.

`as_of` and `known_at` move the claims and findings of `threat`, `report` and `flow` in time, and
nothing else.

**Restricted sources are kept from agents.** A source marked red or amber+strict, or with a
marking that cannot be read, is withheld from MCP and from a playbook that runs as an agent.
Nothing of it is in the reply. `withheld_sources` counts the withheld sources of the whole
database, the same for every question. A person sees them all, over HTTP or in a playbook that
runs with their authority. Asked for by name, a withheld source is `NOT_FOUND`, in the same words
as one that was never loaded. HTTP's `view_as` changes whose beliefs are read and not this. If your
model runs on your own machine, you can let agents read them, in `gecko.toml`:

```toml
[intel]
agents_read_restricted = true   # false by default
```

What a reply does not say:

- How the threat performed a technique. A procedure is listed because it is tied to a technique
  that the threat uses, not because the threat is known to use the procedure.
- What a group does that this one is attributed to, or the reverse. The attribution is listed or
  noted, and its techniques are not.
- That a threat does not do what is not listed. The links are what the sources reported.
- That two threats with one name are the same. Records are joined by their STIX id, ATT&CK id or
  CVE id, and never by name.

## Worked example

The sample bundle [`sample-bundle/`](sample-bundle/) holds two detections and five playbooks
that take their inputs from `gecko run --args`. It runs against the ATT&CK database:

- `detections/encoded_powershell` detects `T1059.001` (PowerShell);
- `detections/scheduled_task_persistence` detects `T1053.005` (Scheduled Task);
- [`sample-sensors.yaml`](sample-sensors.yaml) declares one Windows sensor that collects Sysmon
  and PowerShell logging, but not the Security log;
- [`sample-procedures/`](sample-procedures/) holds the two scheduled-task procedures
  (`procedures/schtasks_create` and `procedures/register_scheduled_task`) and the hunt
  [`hunts/scheduled_tasks`](sample-procedures/hunts/scheduled_tasks.md), which step 10 runs.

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

**10. Hunt for scheduled tasks.** The hunt `hunts/scheduled_tasks` sets out to find
`procedures/schtasks_create`. Suppose that your searches found nothing. Each run below records
the outcome of a search of one log source. A run writes as an agent, as in
step 4. The first search names `WinEventLog:Security`, which no sensor in the sample file
collects. The search could not have seen the procedure, so it is refused:

```bash
gecko run hunts/scheduled_tasks --database attack --args '{"procedure_id":"procedures/schtasks_create","platform":"Windows","outcome":"not-observed","from":"2026-11-01","to":"2026-11-30","location":"production servers","log_sources":["WinEventLog:Security"],"not_examined":"workstations","confidence":0.8}'
```

```text
Execution failed!
Error: JS Execution Error: Error: Host call failed: the sensor file declares Windows, and no live sensor there collects WinEventLog:Security. Record it as inconclusive, or correct the file (unknown at :1:20)…
```

The second search names `WinEventLog:Sysmon`, which the sample sensor collects. The finding is
recorded. Its text says what was left out, and that the Security log, which can also show the
procedure, was not searched:

```bash
gecko run hunts/scheduled_tasks --database attack --args '{"procedure_id":"procedures/schtasks_create","platform":"Windows","outcome":"not-observed","from":"2026-11-01","to":"2026-11-30","location":"production servers","log_sources":["WinEventLog:Sysmon"],"not_examined":"workstations","confidence":0.8}'
```

```json
{"belief_id":"mem/bel/01MB2CA1K90DXB2ZTXXV03ZYZ3","sensor_check":"collected","text":"Not observed: Scheduled task created with schtasks.exe (procedures/schtasks_create, T1053.005) on Windows, production servers, 2026-11-01 to 2026-11-30, in WinEventLog:Sysmon. Not examined: workstations. Not searched, though it can show this: WinEventLog:Security."}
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

## `record_finding`

A playbook granted the `cyber-gecko:record_finding` scope calls
`gecko.callExtension("cyber-gecko", "record_finding", args)`. It records what a search for one
procedure found, as a belief with a `procedure-finding` edge, one `finding-source` for each log
source, one `finding-technique` for each ATT&CK id of the procedure, and `finding-hunt` when a
hunt made the search. [Findings](#findings) says what it refuses and why.

| Argument | Type | |
| --- | --- | --- |
| `procedure_id` | string | The procedure's concept id, such as `procedures/schtasks_create`. |
| `hunt_id` | string | Optional: the concept id of the hunt that made the search. Required unless `outcome` is `observed`. The hunt must list the procedure. |
| `platform` | string | One of the platforms the procedure lists, spelled as ATT&CK spells it. |
| `outcome` | string | `observed`, `not-observed` or `inconclusive`. |
| `from` | string | The start of the period searched: a date (`YYYY-MM-DD`, in UTC) or an RFC 3339 time. |
| `to` | string | The end of the period searched, in the same forms. As a date it means the end of that day. |
| `location` | string | Which part of the estate was searched, in words. |
| `log_sources` | string array | The log sources searched, at least one. |
| `not_examined` | string | What was left out, in words. Required for `not-observed`. |
| `inconclusive_because` | string | Why nothing can be said. Required for `inconclusive`, and for it alone. |
| `method` | string | As for `claim`: required in a human's run, and refused in an agent's. [Who names the method](#who-names-the-method). |
| `confidence` | number | In `[0.0, 1.0]`, and below `1.0` for `llm-synthesis`. |
| `evidence` | string array | Optional memory ids that back the finding. |
| `visibility` | string | Optional: `private` (the default) or `team`. Anything else is refused. |

Any other argument is refused, naming it.

The reply is `{ "belief_id", "text", "sensor_check" }`. `text` is the finding's text as GECKO
wrote it, and `sensor_check` is as [Findings](#findings) describes it.

## `revise_finding`

A playbook granted the `cyber-gecko:revise_finding` scope calls
`gecko.callExtension("cyber-gecko", "revise_finding", args)`. It revises a current finding the
caller may see: it ends the finding with a successor about the same search. A search made again
is not a revision but a finding of its own. The
successor keeps the finding's procedure, its ATT&CK ids and the definition hash it was made
with. Its hunt is the finding's own, or one it gains if it had none.

| Argument | Type | |
| --- | --- | --- |
| `belief_id` | string | The current finding's memory id. |
| `hunt_id` | string | Optional: a hunt for a finding without one, or the finding's own. Another hunt is refused, since a revision cannot change the hunt. |
| `platform`, `outcome`, `from`, `to`, `location`, `log_sources`, `not_examined`, `inconclusive_because` | | As for `record_finding`. Everything the finding says is given again. |
| `method`, `confidence`, `evidence` | | As for `record_finding`. |
| `visibility` | string | Optional: `private` or `team`. When absent, the revision keeps the finding's visibility. |
| `reason` | string | Required and non-blank: why the finding is revised, recorded on the ending. |

Any other argument is refused, naming it.

The reply is `{ "belief_id", "replaced", "edge_id", "text", "sensor_check", "undermined" }`: the
successor, the finding it replaced, the ending, the text and `sensor_check` of the successor, and
`undermined` as [`promote_claim`](#promote_claim) gives it.

- A belief that is absent, not visible to the caller, or not a finding is refused as not found.
- A finding whose procedure is retired cannot be revised, since the procedure's platforms and log
  sources are gone with its file. End it with `mem.end` if it is wrong.
- A finding of a hunt that is retired, or that does not list the procedure, cannot be revised to
  `not-observed` or `inconclusive`. End it and record another. A revision to `observed` is still
  allowed.
- A finding whose own hunt is a draft again can be revised. A hunt given to a finding without one
  must not be a draft.
- A finding with an ending in force, also one still to come, is refused, naming the ending, as
  for a verdict.
- A successor whose tier would be below the finding's is refused as an entrenchment violation,
  and so is an agent's revision of a `user-stated` finding.

## `findings`

A playbook granted the `cyber-gecko:findings` scope calls
`gecko.callExtension("cyber-gecko", "findings", args)`. It reads the findings that hold, which
the caller may see. [Findings](#findings) says what each read returns.

| Argument | Type | |
| --- | --- | --- |
| `procedure` | string | The procedure's concept id. |
| `technique` | string | An ATT&CK id such as `T1053.005`. |
| `hunt` | string | The hunt's concept id, such as `hunts/scheduled_tasks`. |
| `as_of` | string | Optional: an RFC 3339 time. The findings that hold at this world time. |
| `known_at` | string | Optional: an RFC 3339 time. The findings as recorded at this time. Alone, it also sets the world time. |

Give exactly one of `procedure`, `technique` or `hunt`; none, several and a blank one are
refused. Any other argument is refused, naming it.

The reply is `{ "basis", "hunt", "findings", "without_findings" }`. `hunt` is null unless the read
is of one hunt. `without_findings` is null unless the read is of a technique or a hunt.

A procedure or hunt that is absent is refused as not found. So is a retired one with no finding
in the read, and an ATT&CK id that neither ATT&CK nor a finding has.

Each finding has `belief_id`, `text`, `procedure`, `techniques`, `platform`, `outcome`, `hunt`,
`from`, `to`, `age_days`, `location`, `log_sources`, `not_examined`, `inconclusive_because`,
`sensor_check`, `entrenchment`, `confidence`, `visibility`, `owners`, `method` and `ending`.
