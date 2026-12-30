---
type: playbook
title: Read a folder
description: Lists a folder you have approved, or returns the text of one file in it.
engine: quickjs
scopes: ["files:notes"]
tags: [js, wasm, files]
---

# Read a folder

This playbook lists one level of the folder `notes`, or returns one file of it. It writes nothing.

- **Who gets the text:** whoever runs the playbook, an agent included.

## Before the first run

1. Name a folder `notes` in `gecko.toml` (see `docs/INSTALL.md`):

   ```toml
   [folder.notes]
   description = "Daily notes"
   path        = "/Users/me/notes"
   ```

2. Turn the folder on for this playbook, in GECKO Studio under **Permissions**.

## Arguments

None lists the folder itself. A path is relative to it.

```json
{ "list": "2026" }
```

```json
{ "read": "2026/12-28.md" }
```

```javascript
const { list, read } = gecko.args;
read === undefined ? files.list("notes", list) : files.read("notes", read);
```
