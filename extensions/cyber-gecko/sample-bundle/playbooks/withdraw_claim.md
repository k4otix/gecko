---
type: playbook
title: Withdraw a detection claim
description: Ends a detection claim's belief, so its technique counts as undetected again.
engine: quickjs
scopes: [mem:end]
tags: [cyber, detection, memory]
---

# Withdraw a detection claim

Ends the belief `belief_id` that `playbooks/claim_detection` returned, giving a
`reason`. The claim stops counting: its technique returns to the coverage gaps, and the
detection leaves the blind list. The belief stays in the graph as `retracted`, along with
the reason and who ended it. The reply's `edge_id` names the ending, which can itself be
withdrawn to bring the claim back.

A claim that a human stated can be ended only by a human's run, so start this playbook
with `gecko run --as-human` for one.

```javascript
const { belief_id, reason } = gecko.args;
mem.end(belief_id, null, { reason });
```
