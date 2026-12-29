# Private HIA decision before adoption

The earlier [reader](HIA_PROTOCOL.md) checks a completed trace. This
experiment interrupts the same client at its first proposal, before it
records an adoption intent or calls the service. It reads the measurements,
cost ledger, slot snapshot and both issued ELF files. The only adoption
call in the harness receives its arguments from the HIA program's output.
The existing service still validates the receipts and conditional update.

Run with the pinned SDK and build paths from the reader in a fresh,
private Linux x86-64 environment.

```sh
python3 -IB tests/check_hia_before_adopt.py "$ROOT" "$DIRECT" "$CONTROLLER_FLAT" "$G3"
```

`protocol_before_adopt.hepta.inc` supplies complete numbered HIA
definitions for a private variant. The script combines them with the exact
`protocol_transcript.hepta` without changing that file. Functions 0, 27,
37, 43 and 58 are replaced and functions 87 through 89 are added. The
[original test](check_hia_protocol.py) remains independently runnable.
The complete source has 314811 bytes and SHA-256
`695b1e197779f277eee6f59bc02120bdf3e1624efaeb7e4b19a9cf2665c3f1b3`.
The flat program has 271975 bytes and SHA-256
`a7169f16af00dca9f25cf87dd2d58376f35863963f62d5fcaf5c2e9711e05766`.

## Decision contract

`HIAPRE01` introduces eleven little-endian unsigned 64-bit fields.
The first four are the policy, minimum file-byte saving, observed baseline
size and observed rewrite size. The remaining seven give the lengths of
the six original evidence bodies defined by `HIADOC01` and the exact
proposed arguments. Those seven bodies precede the ordered exchange
records. Phase 24 moves directly to the evidence pages and read-only slot
observation. No adoption, stale retry or rollback belongs to this prefix.

The caller uses the native canonicalization and digest owners from the
earlier reader to check the requests and content references. Extra SDK
reads of the actual files are outside that prefix. HIA checks their measured
lengths, both sets of VM and native results for all 256 inputs, the selected
objective, the proof references and the proposed slot update. Both the
second frozen context arguments and evaluation arguments must exactly
match their captured bytes. The expected current value must equal the
freshly observed slot version. The profile recognizes only an empty slot
at generation 0 and epoch 0 or a restored baseline at generation 0 and
epoch 2 without outstanding leases.

A malformed input yields no output. A terminal decision has four
little-endian words containing the code, two measured sizes and epoch.

| Code | Decision | Bytes following the four words |
| --- | --- | --- |
| 1 | The explicit file-size experiment meets the threshold | Exact checked adoption arguments |
| 2 | Keep because the minimum file-byte saving was missed | None |
| 3 | Keep because the requested economic justification is incomplete | None |

Policy 0 is the file-size experiment. Policy 1 requires evidence of
complete external and search costs and proven net benefit. The fixed
fixture explicitly lacks those claims, so policy 1 can only retain here.
The experiment grants no strict economic approval for future workloads.
The selected file-size policy is an explicit private test choice.

## Recovery and limits

The first pass exercises both retain paths before permitting the separate
file-size trial. It checks that neither retention reaches the mutation API.
A real consumer pins the selected generation, remains on it after rollback,
and is released. A new consumer must see the restored baseline.

The second pass closes and reopens the same temporary database. It reuses
the original client request keys to replay the recorded receipts and uses
fresh keys for current slot observations. Neither retain path may cause a
second mutation. The reopened baseline must execute successfully and the
final lease count must be zero.

Each pass checks twelve invalid inputs, including a changed candidate,
receipt, epoch and proof order, an extra field and an incorrect return
changed in both copies of the last native observation. Successful output
summarizes the results and contains no actual request keys or lease handles.
Native decision timings exclude SDK execution, evidence collection,
hashing and deployment work. Use the separate wall time for the test run.

The host supplies the private evidence, policy and checked artifact sizes,
and decides whether to submit the emitted arguments. Repeating a proposal
outside this harness could still reach the public SDK. This private test integration leaves production enforcement unchanged.
It gives no proof about arbitrary callers.
