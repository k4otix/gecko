# ledger-probe

Probes of TypeDB behaviour. `schema` defines `schema/candidate.tql` in a fresh database;
`reads` writes one history of 10,000 beliefs to the shipped memory schema and to the candidate
one, checks that both answer alike, and times the reads they share; build it with `--release`.
`stores` writes one
history of 10,000 beliefs through the operations of `mem-gecko` and `gecko-ledger`, embeds it
with the stub (eight to ten minutes in all) and times their public reads turn by turn; it needs
`--release` too, and fails when a read other than recall over embeddings costs more than 1.5
times the old one.
`recursion` checks blast-radius functions that step only over edges in force against ids
computed here, to depth 500 and round a cycle. `head` races two writers on the ledger head and
counts which commits TypeDB refuses.

The probe refuses port 1729. Each run creates a `ledgerprobe_<ulid>` database and deletes it
when it ends; a run that is killed leaves its database behind.

## What the reads cost

`stores` on an Apple silicon laptop with a load average of 5 to 10, medians of 15 calls:

| read | old, ms | new, ms | new / old |
|---|---|---|---|
| belief list | 379 | 346 | 0.91 |
| belief card | 3.1 | 2.9 | 0.96 |
| linked beliefs | 614 | 452 | 0.74 |
| provenance, 99 deep | 1632 | 53 | 0.03 |
| blast preview, 169 dependents | 69 | 41 | 0.59 |
| run list | 992 | 932 | 0.94 |
| run page | 22 | 19 | 0.85 |
| diff over 2,500 endings | 1256 | 581 | 0.46 |
| anomaly page | 65 | 75 | 1.15 |
| timeline page | 230 | 169 | 0.73 |
| watermark | 24 | 12 | 0.51 |
| recall without embeddings | 1416 | 156 | 0.11 |
| recall over 8,763 embeddings | 145 | 405 | 2.79 |

Recall over embeddings compares the query with every one, because the vector index leaves out
matches without saying so. With a floor that no belief reaches, that comparison alone took 157 ms
against 3 ms, at a load average of about 9; the rest is reading what is above the floor, which for
the stub is every belief.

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
