---
type: playbook
title: Claim a detection
description: Records that a detection detects an ATT&CK technique, as a belief with its confidence.
engine: quickjs
scopes: [cyber-gecko:claim]
tags: [cyber, detection]
---

# Claim a detection

Asserts that the detection `logic_id` (a concept id in this bundle) detects the ATT&CK
technique `technique_id` (an ATT&CK id such as `T1059.001`, not a concept id).

- `method` says how you know it: `human-assertion`, `external-tool` or `llm-synthesis`. Only a
  run started with `--as-human` names it, and must. An agent's run leaves it out: the claim is
  `external-tool` when its evidence cites a successful tool call, `llm-synthesis` otherwise.
- `confidence` is in `[0.0, 1.0]`, and below `1.0` for `llm-synthesis`.
- `evidence`, optional, lists memory ids that back the claim.
- `procedure_id`, optional, is the concept id of the procedure the detection sees, such as
  `procedures/schtasks_create`. Without it, the claim does not say which way of performing the
  technique it covers.
- `visibility`, optional, says who may see the claim: `private` (the default) or `team`.
  Coverage and blindness count only the claims the reader may see.

The reply's `belief_id` is what `playbooks/withdraw_claim` takes to withdraw the claim.

```javascript
const { logic_id, technique_id, procedure_id, method, confidence, evidence, visibility } = gecko.args;
gecko.callExtension("cyber-gecko", "claim", {
    logic_id,
    technique_id,
    procedure_id,
    method,
    confidence,
    evidence,
    visibility,
});
```
