---
type: playbook
title: Recall then assert (epistemic memory)
description: Demonstrates the mem.* sandbox namespace — recall prior beliefs, then assert a new one that is auto-linked to what it was built from.
engine: quickjs
scopes: [mem:recall, mem:assert]
tags: [demo, js, wasm, memory]
---

# Recall then assert

This playbook shows GECKO's epistemic-memory surface inside the WebAssembly
sandbox. The `scopes` frontmatter grants exactly two capabilities —
`mem:recall` and `mem:assert` — and the sandbox **default-denies** every host
call that is not listed (S3), so a program can only reach the memory functions it
was explicitly granted.

The `mem.*` namespace is ergonomic sugar over the host memory bridge:

- `mem.recall(query, { maxChunks })` returns an array of prior beliefs
  (`{ id, text, score, matched_identifiers }`) most relevant to `query`: by similarity
  when semantic recall is enabled, and by the words and identifiers they share with it.
- `mem.assert(text, evidenceIds)` records a new **belief** derived from that
  evidence and returns its `{ id }`. Because the recall and the assert run in the
  **same** doc-run, GECKO links the new belief to the recall it was built from — you
  don't wire that up yourself.
- With semantic recall enabled, `mem.assert` writes nothing when a belief that holds
  already says nearly the same, or when a person retracted one that did. It then returns
  `{ near_duplicates }` instead of an `id`, so running this playbook twice does not store
  its belief twice, and it does not bring back a belief that a person rejected.

The host decides who the run is and with what authority it acts; the sandbox cannot
supply either. The playbook runs as an agent, so it does not say how it came to its
belief: the host decides that from the evidence.

```javascript
// Surface prior beliefs relevant to the investigation.
const chunks = mem.recall("lateral movement", { maxChunks: 5 });
console.log(`recalled ${chunks.length} prior memories`);
for (const c of chunks) {
    console.log(`  - ${c.id} (score ${c.score.toFixed(3)}): ${c.text}`);
}

// Assert a new belief FROM that evidence. Passing the recalled ids as evidence is
// what lets GECKO link the belief to the recall. On an empty store recall returns [],
// and the belief is simply recorded without evidence.
const asserted = mem.assert(
    "the host was likely compromised via SMB lateral movement",
    chunks.map((c) => c.id),
);
const near = asserted.near_duplicates || [];
const known = near.find((belief) => !belief.retracted);
const belief = asserted.id || (known ? known.id : null);
if (asserted.id) {
    console.log(`asserted belief ${belief}`);
} else if (known) {
    console.log(`already believed as ${belief}`);
} else {
    console.log(`not asserted: ${near[0].retracted.ender} retracted ${near[0].id}`);
}

// The final evaluated expression becomes the run's structured output.
({
    recalled: chunks.length,
    belief,
});
```
