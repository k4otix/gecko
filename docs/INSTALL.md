# Installing GECKO

`gecko` ships as a small (tens-of-MB) per-platform binary via [GitHub
Releases](https://github.com/k4otix/gecko/releases). **Neither the ~1.3GB
embedding model nor TypeDB is ever bundled in that download** — both are
runtime assets that get staged into a local cache on first use. This keeps the
install fast; the two heavy pieces are opt-in and explicit.

## 1. Install the binary

```bash
curl -fsSL https://raw.githubusercontent.com/k4otix/gecko/main/scripts/install.sh | sh
```

This detects your OS/arch, downloads the matching archive from the latest
GitHub Release (`aarch64-apple-darwin`, `x86_64-apple-darwin`, or
`x86_64-unknown-linux-gnu`), and installs the `gecko` binary to `~/.local/bin`
(falling back to `/usr/local/bin` if that isn't writable/creatable).

Alternatives:

- **Homebrew**: a formula template lives at `HomebrewFormula/gecko.rb` in this
  repo. A real tap (`k4otix/homebrew-gecko`) is a separate repository that
  publishes a filled-in copy of that template per release — see the
  instructions at the top of the file. Once a tap exists: `brew install
  k4otix/gecko/gecko`.
- **From source**: `cargo install --path gecko-bin` (see the root
  [README.md](../README.md#building--installation)). This compiles candle
  (`real-embedder` is default-on) but, like the release binary, never
  downloads the model at build time.
- **Manual**: download the archive for your platform directly from the
  [Releases page](https://github.com/k4otix/gecko/releases), extract it, and
  place the `gecko` binary on your `PATH`.

## 2. First run (local / online)

Once `gecko` is on your `PATH`:

```bash
# 1. (optional) write a default gecko.toml in the current directory
gecko init

# 2. Bring up TypeDB. In the default `orchestrated` mode this downloads the
#    PINNED TypeDB server into the local cache (once) and runs it as a
#    managed child process — no separate install, no Docker required.
gecko up

# 3. Sync a knowledge bundle and confirm everything works end to end.
gecko sync sample-bundle
```

This basic path is **records-only**: the default `gecko init` config ships
with `[semantic_index] enabled = false` (embedder `"stub"`), so nothing above
touches the ~1.3GB embedding model. `gecko down` stops the managed TypeDB
child when you're done.

### Opt in to semantic retrieval

Recall over the synced graph falls back to a non-vector path until you
explicitly enable semantic recall:

```bash
# One-time download of the embedding model (~1.3GB). Explicit and opt-in —
# nothing in step 2 above fetches it silently.
gecko model fetch
```

Then set, in `gecko.toml`:

```toml
[semantic_index]
enabled  = true
embedder = "candle"   # the bge-large-en-v1.5 model
```

Beliefs written before the model is staged, or under another embedder, carry no
usable embedding and are recalled only by an identifier they contain. `gecko doctor`
warns with a count, and `gecko index rebuild` (`--dry-run` to preview) embeds them.

Both the model and the TypeDB server live under the GECKO cache root
(`~/.cache/gecko` by default; override with `GECKO_CACHE_DIR` or
`[cache_dir]` in `gecko.toml`) — never inside the binary or the repo.

## 3. Air-gapped / enterprise install (no runtime downloads)

For environments without outbound network access, stage both heavy assets
ahead of time on a machine that does have access, copy them over, and point
`gecko.toml` at the staged copies instead of letting it fetch anything:

```toml
[semantic_index]
enabled    = true
embedder   = "candle"
model_id   = "BAAI/bge-large-en-v1.5@<pinned-revision>"
auto_fetch = false                              # default — never a silent pull
model_path = "/opt/gecko/models/bge-large-en-v1.5"  # pre-provisioned model dir
                                                     # (config.json, tokenizer.json,
                                                     # model.safetensors)

[typedb]
mode     = "external"       # gecko connects only; it never manages the process
endpoint = "typedb.internal.example:1729"  # a TypeDB server you run/manage yourself
```

Steps:

1. On a connected machine, run `gecko model fetch` (or `gecko model fetch
   --path <dir>`) to stage the model, then copy that directory to the
   air-gapped host (or to shared storage it can read) and set `model_path`
   above to point at it.
2. Stand up TypeDB yourself on/near the air-gapped host (a manually installed
   TypeDB server, or `docker compose up -d` with the image pre-pulled/mirrored
   internally) and set `[typedb] mode = "external"` with `endpoint` pointing
   at it. `gecko` will connect to it but will never try to download or manage
   a TypeDB process in this mode.
3. Run `gecko schema-init` and `gecko sync <bundle>` as usual — no network
   access is required at this point, since both `model_path` and `endpoint`
   are pre-provisioned.

`auto_fetch = false` is the config default everywhere (not just air-gapped
setups): GECKO never silently pulls the 1.3GB model. It is only ever fetched
via the explicit `gecko model fetch` command, or (if you set `auto_fetch =
true`) lazily on first embed — a choice you opt into, not a default.

## 4. Connections for playbooks (optional)

A playbook has no network unless you give it a **connection**: an address you name in
`gecko.toml`, which a playbook reaches by name and never by address. A connection is off for
every playbook until a person turns it on for that playbook (see below).

```toml
[connection.virustotal]
description  = "File reputation"                 # optional; shown to whoever decides
url          = "https://www.virustotal.com/api/v3"
methods      = ["GET"]                           # "GET" (the default) and "POST"
headers      = { x-tool = "gecko" }              # optional; added to every request
evidence     = false                             # true: a 2xx answer may be cited as a fact
timeout_secs = 30                                # 1 to 600 (the default is 30)
# allow_http = false                             # true allows http to another computer
```

- **`url`** is `https`, or `http` to this computer (`localhost`, `127.0.0.1`, `[::1]`). `http` to
  another computer needs `allow_http = true`, and then the key and the data cross the network
  unencrypted. The URL has no user name, query or fragment. Every request stays under its path.
- **`headers`** may not set a header that the client or the playbook sets, such as `host`,
  `accept` or `content-type`.
- **Names** are not empty and hold no `.`, `:` or space.
- A table with a mistake is off by itself; the other connections still work.
  `gecko doctor --check connections` says why.
- Never point a connection at TypeDB or at gecko-server: a playbook that reached TypeDB could
  write whatever it likes. A request to the `[typedb] endpoint`'s port on this computer is
  refused, and so is one to gecko-server's port from a run that gecko-server started. Nothing
  refuses TypeDB's HTTP port, or a TypeDB on another computer.
- Treat a `gecko.toml` you did not write like a Makefile you did not write: it can name commands
  (`[check.<name>]`).

### Keys in `credentials.toml`

A key never goes in `gecko.toml`. It goes in `credentials.toml`, in the config directory:

```toml
["api.example.com"]
Authorization = "Bearer <key>"

["http://model.lan:8080"]
x-api-key = "<key>"
```

- **The config directory** is `GECKO_CONFIG_DIR` if it is set (it must be absolute), else
  `$XDG_CONFIG_HOME/gecko`, else `~/.config/gecko`.
- **Each entry is an origin**: a scheme, a host and a port. A bare host such as
  `api.example.com` means `https` on port 443 only. Write `http://` or a port to name anything
  else. A key is sent only to its own origin.
- **Permissions** (Unix): the file must be yours and give no access to group or others (mode
  `0600`, or `0400`). Otherwise it is refused, and every connection to another computer is off;
  one to this computer still works, without its key. The directory must be yours too, and not
  writable by group or others. Otherwise every connection is off.
- **Headers** in `credentials.toml` may not repeat a header that `gecko.toml` gives the same
  connection.

No restart is needed for connections, keys or approvals, nor for [folders](#5-folders-for-playbooks-optional):
each is read when a playbook uses it. `gecko-server` and `gecko-mcp` read every other setting in
`gecko.toml` once, at their start. To see which of them were changed since and wait for a restart, ask
`GET /api/v1/config/pending`, or `status` over MCP, whose `config` is absent when nothing waits. Each
answers for its own process, with names and never values:

- `changed` lists the settings, such as `typedb.endpoint`. One that a flag or an environment variable
  decides, such as `--port`, is left out, since a restart would not change it.
- `unusable` means that the process would not start with the file as it is. A directory that does not
  exist, a port in use and an unknown extension are not noticed here.
- `unknown` means that the file did not answer within 3 seconds.

### Turning a connection on

A playbook declares the scope `http:<name>` in its frontmatter. Until a person approves it, its
runs refuse the connection. To approve it, use GECKO Studio, or send
`POST /api/v1/db/{db}/playbook/permission?id=<concept id>` with
`{"scope": "http:<name>", "allowed": true, "review": "<review>"}`. The `review` is the one that
`GET /api/v1/db/{db}/playbook` shows for that scope under `permissions`. It stands for the
playbook's program, its declared scopes, and the connection's `url`, `methods`, fixed `headers`
and `evidence`.

The approval turns off again when any of those changes, when a person turns it off, or when the
approvals file cannot be read.

- **A run as human** (`gecko run --as-human`, or **Run as human** in GECKO Studio) uses no
  connection, even one that is on.
- **Approvals** are kept in `approvals.json` in the config directory, on this computer. They are
  kept per TypeDB server and per database. Every host that should see one approval (`gecko`,
  `gecko-mcp`, `gecko-server`) must reach the same TypeDB address and use the same config
  directory.
- **Containers.** The shipped image runs as root, so a config directory bind-mounted from your own
  user is refused, since it is not owned by root. Run the container with `--user` set to your user,
  or keep the config directory in a volume the container owns.
- **Check.** `gecko doctor --check connections` lists the connections that are ready and why any
  is not.

### A model for the sample playbook

`sample-bundle/playbooks/extract_beliefs.md` calls a model through the connection `model`. For
Ollama on this computer:

```toml
[connection.model]
description  = "Local model"
url          = "http://127.0.0.1:11434/v1"
methods      = ["POST"]
timeout_secs = 300
```

- Leave `evidence` off: what a model says is not evidence.
- Ollama silently drops the start of a prompt that is longer than the model's context window,
  and answers all the same. Raise the window with `OLLAMA_CONTEXT_LENGTH` before you raise
  `MAX_SIZE` in the playbook.
- Give each agent an `[identity] actor` of its own, other than the server's, so that private
  candidates stay out of its recall.

## 5. Folders for playbooks (optional)

A playbook reads no file unless you give it a **folder**, which you name in `gecko.toml`. A
playbook reaches it by that name, and can list it and read the files in it and below it. It
cannot write. A folder is off for every playbook until a person turns it on for that playbook.
Folders need macOS or Linux.

```toml
[folder.notes]
path        = "/Users/me/notes"
description = "Daily notes"      # optional; shown to whoever decides
evidence    = false              # true: a file may be cited as a tool's fact
```

- **`path`** is absolute, with no `~` or `..`. It may be a symlink: the approval is for the
  directory that it leads to, and turns off when it leads elsewhere.
- **Hidden files and links** are left out: nothing whose name starts with `.`, and no symlink, in
  any part of a path.
- **`evidence`** suits files that hold facts, such as a tool's reports. Leave it off for notes. A
  belief that cites a file keeps the file's path in the folder, which whoever sees the belief can
  see.
- **Refused folders:** one that holds, or lies in, the config directory or GECKO's cache, or that
  holds the `gecko.toml` in use or `[server] token_file`. So your home directory is refused: name
  the folder in it that you mean. GECKO knows only the directories that its own process uses. If
  another process has its own `GECKO_CONFIG_DIR` or cache, do not name a folder that holds them.
- **Shared folders:** do not name a folder that another account on the computer can write to. That
  account could put a hard link there to a file of yours that it cannot read itself.
- **A drive that is gone** makes its folder not ready after 3 seconds. GECKO asks it again once the
  first call has ended.
- **With a connection too:** a playbook that has a folder and a connection can send the files to
  that address.

A folder is turned on as a connection is, with the scope `files:<name>`: in GECKO Studio, or with
the `review` that `GET …/playbook` shows. The review stands for the playbook's program, its
declared scopes, the directory and `evidence`. A run as human uses no folder. No restart is needed.
`gecko doctor --check folders` lists the folders that are ready and why any is not.

`sample-bundle/playbooks/read_folder.md` lists or reads a folder named `notes`.

## 6. Editing playbooks (optional)

A person can read, preview and save a playbook's file through `gecko-server`. This works only in
a directory that `gecko.toml` lists:

```toml
[server]
allowed_roots  = ["/Users/me/gecko"]          # what sync routes may read
editable_roots = ["/Users/me/gecko/bundles"]  # each lies in one of allowed_roots
```

- **Off by default.** With no `editable_roots`, every editor route answers `403 FEATURE_DISABLED`.
  Files are not edited on Windows.
- **Each root is an allowed root or lies inside one**, where the allowed roots are `allowed_roots`
  and any `--allow-root`. A root outside them is refused at start.
- **A bundle is editable** only when its directory, as the database has it, lies in one of the
  roots.
- **Anyone holding the server's token** can read every Markdown file of an editable bundle that is
  not hidden, no link and at most 512 KiB, and can make any directory in an editable root a bundle
  by syncing it. They can preview or save a text as a playbook's file. A text that is not a playbook is refused: it
  needs frontmatter with a `type` and an `engine`, and a non-empty code block in that language.
- **A save writes that file and nothing else.** It replaces a file only if the `revision` it was
  read with still matches. It creates a file that does not exist yet, unless another bundle holds
  that id. A save syncs nothing. A sync is a separate step, and the preview shows what it would do.
- **Scopes.** A text can declare any scope. Once it is synced, a scope of GECKO's own, such as
  `mem:assert`, is on unless a person turned it off; a connection or a folder is off until a person
  approves it for that very program. The preview's `permissions` shows which it will be. So whoever
  may edit and sync can also change what a playbook does to the database: list only directories
  whose playbooks they may change.

## Reference: what's bundled vs. what's runtime

| Artifact | In the release binary? | How it gets there |
|---|---|---|
| `gecko` executable (incl. compiled-in candle embedder) | Yes | Built by `.github/workflows/release.yml` (`cargo build --release --features real-embedder --bin gecko`) |
| Embedding model weights (~1.3GB) | **Never** | `gecko model fetch`, or lazily on first embed if `auto_fetch = true` |
| TypeDB server | **Never** | `gecko up` in `orchestrated` mode (downloads the pinned version once); or run your own and use `external`/`compose` mode |
