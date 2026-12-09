# Native construction source capture: replacement FIFO refusal

The audited Runtime candidate is
`6723b0868ae3c8d0a684786b97cc38301e4274c0`, under its explicit `hia/` source
root. Four public construction readers checked a path with `lstat`, then
opened it again through `Path.read_bytes`. A regular source replaced by a
writerless FIFO after the check blocked the second open. A metadata check
after that read cannot enforce refusal while the open is blocked.

The affected readers are `public_hia_service_compiler.read_regular`,
`public_hia_service_external.read_regular`, `public_current_member_compiler.read`,
and `public_current_service_helper.read`. The helper-image constructor delegates
to the fourth reader and receives the same correction.

Each reader now opens with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, compares the
opened descriptor with the inspected device, inode, mode, link count, size,
mtime and ctime before reading, and rechecks both the descriptor and path after
capture. Capture stops at the original size plus one byte; growing or truncated
sources cannot become an accepted snapshot. Every opened descriptor is closed
on success or failure. Existing canonical-path, file-mode and single-link
requirements remain intact.

## Evidence and scope

`tests/test_hia_source_capture.py` substitutes an actual FIFO after the first
successful metadata observation. The unmodified four readers all exceeded the
three-second observer deadline. The corrected readers refuse immediately, and
the observer verifies that no descriptor leaked. Other controls cover empty
and binary sources, symbolic and hard links, and growth during capture.

`authoring/source_capture_20261209/RELATION.json` records the exact original and
corrected complete source identities and reversible changes. The unchanged
parts of each source are preserved byte for byte. The helper-image construction
relation retains its original predecessor and original transformations, with
the independent capture changes appended. The current public source relation
and manifest must be regenerated through the existing `bind_sources` producer;
historical native results and `CONTINUATION_INPUTS.json` retain their original
source identities.

The same regeneration exposed an existing source-domain mismatch in the audited
candidate: its current binding lists 2,609 sources, but its producer's public
source relation includes only the inputs needed to reproduce 2,581. The 28
omitted inputs are recent post-fork custody and current-compiler sources. The
correction checks every omitted file against its existing complete byte digest,
registers it in the source relation, and reruns the original producer. The
result retains all 2,609 prior names plus the three new correction files. A
separate control binds the original complete name set and all 28 original
digests; an otherwise successful regeneration cannot silently shrink that set.

These are source-capture controls. They do not qualify the full native compiler,
complete public MCP graph, installation, SSH lifecycle or another operating
system. This correction preserves all native compilation, proof and execution
gates. It does not claim to sandbox a hostile filesystem or bound a regular
file read stalled inside a kernel or network filesystem.

Run the new controls with:

```sh
python -B hia/tests/test_hia_source_capture.py -v
```

The broader original `test_hia_current_*.py` discovery also exposes a separate
pre-existing missing input: `hia/.github/scripts/hia_native_prepare.py` is absent
from the audited candidate but imported by
`hia/tests/test_hia_current_observation_migration.py`. That missing source must
be restored with its original provenance before the complete discovery suite
can pass; omitting the test is not a closure of that blocker.
