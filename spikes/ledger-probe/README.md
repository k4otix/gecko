# ledger-probe

Probes of TypeDB behaviour. `schema` defines `schema/candidate.tql` in a fresh database;
`reads` writes one history of 10,000 beliefs to the shipped memory schema and to the candidate
one, checks that both answer alike, and times the reads they share; build it with `--release`.
`stores` writes one
history of 10,000 beliefs through the operations of `mem-gecko` and `gecko-ledger` (about five
minutes) and times their public reads turn by turn; it needs `--release` too.
`recursion` checks blast-radius functions that step only over edges in force against ids
computed here, to depth 500 and round a cycle. `head` races two writers on the ledger head and
counts which commits TypeDB refuses.

The probe refuses port 1729. Each run creates a `ledgerprobe_<ulid>` database and deletes it
when it ends; a run that is killed leaves its database behind.

## A throwaway server

Use TypeDB 3.16.0-rc1. `gecko up` unpacks it under
`~/.cache/gecko/typedb/3.16.0-rc1/dist/`; the server binary is `server/typedb_server_bin`
inside the unpacked directory. Start it on port 1730 over a temporary data directory, in its
own terminal:

```bash
server=$(echo ~/.cache/gecko/typedb/3.16.0-rc1/dist/*/server/typedb_server_bin)
dir=$(mktemp -d)
"$server" \
  --server.listen-address 127.0.0.1:1730 \
  --server.http.enabled false \
  --storage.data-directory "$dir/data" \
  --logging.directory "$dir/logs" \
  --diagnostics.monitoring.enabled false
```

Then, from the repository root:

```bash
cargo run --manifest-path spikes/ledger-probe/Cargo.toml -- --addr 127.0.0.1:1730 schema
```

Stop the server with Ctrl-C in its terminal, then remove its directory with `rm -rf "$dir"`.

The recursion probes may crash the server, so never point them at a server that holds
anything you want to keep.
