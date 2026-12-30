---
type: threat-hunt
title: Scheduled tasks for persistence on servers
description: Searches Windows server logs for scheduled tasks that an intruder registered to start their program again.
hypothesis: An intruder on our Windows servers persists with a scheduled task
procedures: [procedures/schtasks_create, procedures/register_scheduled_task]
prompted_by: APT29, from last week's report
engine: quickjs
scopes: [cyber-gecko:record_finding]
tags: [windows, persistence, hunt]
---

# Scheduled tasks for persistence on servers

**Where to look.** Every Windows server in the production estate, over the last 30 days.

**Query ideas.** Run the queries that each log source supports:

- `WinEventLog:Sysmon`: process creations (event 1) for `schtasks.exe` whose command line
  holds `/create`. Note the parent process and the user.
- `WinEventLog:PowerShell`: script block logging (event 4104) that calls
  `Register-ScheduledTask`, or whose text holds an encoded command.
- `WinEventLog:Security`: task registrations (event 4698). Read the task's action and trigger
  from the event, and check the path of the program it starts.

**Malicious or normal.** A task is a lead, not a verdict. Points toward an intruder:

- the program it starts is in a folder that users can write to, such as `%TEMP%`,
  `%APPDATA%`, `C:\ProgramData` or `C:\Users\Public`;
- the action is a shell or script host (`powershell.exe`, `cmd.exe`, `mshta.exe`,
  `rundll32.exe`, `wscript.exe`), or passes an encoded argument;
- it runs as `SYSTEM` or as an account that owns no such job on that server;
- the process that created it is one that does not manage tasks, such as a web server or an
  Office application.

Points toward normal use: a known vendor or management tool, a program under `Program Files`
or `Windows`, and a change record for the same time.

GECKO does not query your SIEM. You run the query, and the program records what it returned,
from the arguments you pass to `gecko run`.

```javascript
gecko.callExtension("cyber-gecko", "record_finding", { ...gecko.args, hunt_id: "hunts/scheduled_tasks" });
```
