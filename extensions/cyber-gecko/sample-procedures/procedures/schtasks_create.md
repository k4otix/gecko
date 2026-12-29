---
type: attack-procedure
title: Scheduled task created with schtasks.exe
description: An adversary runs schtasks.exe to register a task that starts their program again.
techniques: [T1053.005]
platforms: [Windows]
visible_in: [WinEventLog:Sysmon, WinEventLog:Security]
tags: [windows, persistence]
---

# Scheduled task created with schtasks.exe

**What the adversary does.** Runs `schtasks.exe` with `/create`, naming a task, a schedule
or a trigger, and the program to start. The task then runs that program without them.

**What it leaves behind.** A process creation for `schtasks.exe` whose command line holds
`/create` (Sysmon event 1), and the registration of the task, with its full definition
(Security event 4698, which Windows records only when auditing of other object access
events is on).

**What varies and does not matter.** The task's name, its schedule, the account it runs as,
and the program that started `schtasks.exe`. The options can be in any order and case.
