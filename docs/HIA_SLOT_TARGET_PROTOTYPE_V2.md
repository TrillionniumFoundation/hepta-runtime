# Private HIA slot-status target-map diagnostic v2

This additive development diagnostic reproduces the exact existing public graph
adapter with Runtime `747ae6648f3e7b58671a55b9d77b3a55fac48d34` and Core
`4ba019a06df249b8dbe0968d09d0ff1dc79c3291`. It does **not** change the selected
runtime, MCP registry, catalog or any adoption authority. It does not publish
an alternative native runtime binary.

The retained optional slot-map author expects one combined `.byte` row, whereas
the current complete adapter keeps the process-read/status/host selector row and
process-wait selector row separate. The diagnostic reconstructs the original
adapter, verifies its exact digest and the original author's real refusal, and
makes two reversible changes only: the maximum frontend selector 45 becomes 46,
and a new table byte 98 follows the existing selector-45 row. The complete
adapter source inverse must be exact.

The extracted actual native x86-64 target-mapping instructions and byte tables
are compiled and executed: every old selector 0–45 retains its value, selector
46 changes from invalid to owner 98, and additional invalid selectors remain
invalid. Only the target-map routine is executed, not the complete engine.

A fresh, explicitly development-only Core compiler chain produces six HIA
images. Private selector/continuation entry probes preserve every other HIA
function. The previous and successor images are differentially executed over
the 136 frozen declaration names; the new private probe generates actual
`HHIQ0012` bytes from the slot-status selector and original argument bytes. The
machine-code target-map result selects the native successor gateway. That full
gateway entry executes the exact bytes produced by the frontend probe and asks
for child 0 with `HHIPQ002` and the original `tools/call` name and arguments.
The original gateway rejects that frame. Unknown private magics are refused.

The diagnostic stops **before** executing child 0. It proves neither the
ordinary full dispatcher/engine entry nor actual service, SQLite/ledger,
journal/audit, durable worker, installed or cold qualification. Existing
historical composed-protocol receipts retain their own narrower scope. The
current production slot-status declaration is still not registered in the
native compact service. No snapshot grants execution or adoption authority.

## Reproduce

Use two explicit source checkouts at the commits above and a new absolute output
path. Linux x86-64, `cc`, the original Core build dependencies, and Python with
assertions enabled are required. No earlier development image is reused.

```sh
python3 -I -B scripts/diagnose_hia_slot_target_prototype_v2.py \
  --runtime /absolute/path/to/Runtime-747ae664 \
  --hepta /absolute/path/to/Hepta-4ba019a0 \
  --output /absolute/path/to/new-private-output
```

`PUBLIC_SUMMARY.json` records only source identities, counts, bounded results and
scope. The full observables, component captures and generated machine images
remain in the private output directory; only the sanitized summary is retained
in this repository. Do not select the generated adapter or development images
in an ordinary service process.
