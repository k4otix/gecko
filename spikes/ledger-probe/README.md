# ledger-probe

Probes of TypeDB behaviour. `schema` defines `schema/candidate.tql` in a fresh database;
`reads` writes one history of 10,000 beliefs to the shipped memory schema and to the candidate
one, checks that both answer alike, and times the reads they share; build it with `--release`.
`stores` writes one
history of 10,000 beliefs through the operations of `mem-gecko` and `gecko-ledger`, embeds it
with the stub (eight to ten minutes in all) and times their public reads turn by turn; it needs
`--release` too, and fails when a read costs more than 1.5 times the old one,
except a recall that no belief is similar enough for.
`recursion` checks blast-radius functions that step only over edges in force against ids
computed here, to depth 500 and round a cycle. `head` races two writers on the ledger head and
counts which commits TypeDB refuses.

The probe refuses port 1729. Each run creates a `ledgerprobe_<ulid>` database and deletes it
when it ends; a run that is killed leaves its database behind.

## What the reads cost

`stores` on an Apple silicon laptop with a load average of 2 to 5, medians of 15 calls:

| read | old, ms | new, ms | new / old |
|---|---|---|---|
| believed at, now | 824 | 543 | 0.66 |
| believed as of, now | 991 | 605 | 0.61 |
| believed as of, before the endings | 1097 | 647 | 0.59 |
| blast radius, 99 deep | 29 | 27 | 0.93 |
| belief list | 371 | 304 | 0.82 |
| belief list, contested only | 441 | 98 | 0.22 |
| belief card | 2.9 | 2.5 | 0.87 |
| linked beliefs | 499 | 346 | 0.69 |
| provenance, 99 deep | 1259 | 38 | 0.03 |
| blast preview, 169 dependents | 62 | 39 | 0.63 |
| run list | 861 | 771 | 0.90 |
| run page | 21 | 17 | 0.80 |
| diff over 2,500 endings | 1153 | 478 | 0.42 |
| anomaly page | 56 | 63 | 1.12 |
| timeline page | 206 | 154 | 0.75 |
| watermark | 23 | 12 | 0.50 |
| recall without embeddings | 1344 | 132 | 0.10 |
| recall over 8,763 embeddings | 133 | 185 | 1.39 |
| recall that no belief is similar enough for | 1.8 | 95 | 54 |

Recall over embeddings compares the query with every one, because the vector index leaves out
matches without saying so. The last row is that comparison alone. It is a floor under every
recall, so one that few beliefs are similar enough for costs more than 1.5 times the old one;
the probe reports that row without failing on it.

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
