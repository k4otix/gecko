---
type: attack-procedure
title: Scheduled task registered from PowerShell
description: An adversary registers a task with the Register-ScheduledTask cmdlet, without schtasks.exe.
techniques: [T1053.005]
platforms: [Windows]
visible_in: [WinEventLog:PowerShell, WinEventLog:Security]
tags: [windows, persistence]
---

# Scheduled task registered from PowerShell

**What the adversary does.** Builds an action and a trigger in PowerShell and passes them to
`Register-ScheduledTask`. `schtasks.exe` never runs, so a search for its command line does
not see this.

**What it leaves behind.** The script text that calls the cmdlet (PowerShell event 4104,
which needs script block logging), and the registration of the task, with its full
definition (Security event 4698, which Windows records only when auditing of other object
access events is on).

**What varies and does not matter.** The task's name, its trigger, the account it runs as,
and whether the script is a file, typed at a prompt or passed encoded.
