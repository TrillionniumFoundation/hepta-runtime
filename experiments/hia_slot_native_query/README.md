# Native HIA slot query over one immutable fixture

This experiment consumes one JSON-RPC `tools/call` request on stdin and
returns the Agent domain envelope for `hia_slot_status` on stdout. A linked
Linux x86-64 executable carries the request bytes across all five original
HIA components. The new [frame adapter](frame.hepta) supplies the intervening
protocol records. The query executable needs no Python process.

[Hepta b02a624](https://github.com/TrillionniumFoundation/Hepta/commit/b02a624f1e3d387968b826433644f0ba6c47061b)
supplies the five programs. Its current catalog must match
[Runtime 0d16ac6](https://github.com/TrillionniumFoundation/hepta-runtime/commit/0d16ac6684deffd6340f24a3d7de3067c58bc88d)
byte for byte. The older Runtime input and output validators and result
program remain untouched. No production tool, policy or registration changes.

## Byte path

1. The HIA SDK projection supplies the actual argument span. The adapter
   checks the SDK magic, call role, numeric request ID 1 and tool ordinal 15.
2. The HIA input validator consumes those bytes with public schema ordinal 12
   and the pinned catalog. The adapter extracts the slot name and retains the
   complete canonical arguments for the result stage.
3. [The C driver](query.c) executes one parameterized, read-only SQLite query
   joining the slot to its active version and counting active leases across
   generations. It passes the four text columns and count back as bytes.
   The adapter creates a ledger opcode-2 request, including the absent case.
4. The HIA ledger issues a receipt. The adapter builds the snapshot from its
   fields and passes its raw bytes in hex to the HIA result component. That
   component checks the binding, computes the receipt hash and renders JSON.
5. The adapter wraps the result with the fixed test request ID `slot-local`.
   The HIA output validator must return success before any output is written.

The driver owns ABI sequencing, buffer sizes, SQLite and stdio. Python
regenerates the adapter with [the HIA author](author.py), sets up the
fixture and obtains the reference results before launching the executable.
The development ledger manifest identifies the independently compiled flat
image. The [replay](replay.py) also checks all six complete machine images
against the bytes at their final linked symbols. The result's manifest
field identifies the development fixture only.

## Recorded checks

[observed.json](observed.json) records 2,251,221 bytes across six HIA images.
GNU objcopy renames the six exported `f0` symbols for linking. The executable's
two direct shared library dependencies are libc and SQLite. Its adapter is
compiled from HIA by the same checked commands as the other five programs.

The executable ran with an empty PATH. All four output envelopes matched the
reference bytes. Observations distinguish absence from generation zero, check
the maximum unsigned generation with 13 active leases across generations and
exercise the maximum epoch. A separate hosted reader checked each snapshot.
Database bytes remained unchanged. Twelve refusals emitted no stdout, including
an obsolete catalog, an incomplete artifact caught at the output schema,
missing version, leading zero generation and overflowing epoch. Stderr records
a local stage and its numeric return or length. These diagnostics are private
to the experiment.

## Reproduce

Use a private Linux x86-64 development directory, Python 3.12 with
`jsonschema`, a C11 compiler, GNU binutils and `libsqlite3.so.0`. The recorded
driver used GCC 14.2 and binutils 2.44. A different C toolchain can change the
final executable digest. Set HEPTA and RUNTIME to the two source trees above
and SEED to the reviewed executable compiler described in the
[Hepta seed procedure](https://github.com/TrillionniumFoundation/Hepta/blob/b02a624f1e3d387968b826433644f0ba6c47061b/experiments/hia_release_replay/README.md).
Use absolute paths and clear optional HEPTA_HIA_ selectors. From this directory
run the following commands.

~~~sh
set -eu
umask 077
W=$(mktemp -d)
bash "$HEPTA/experiments/hia_wide_direct/native.sh" "$HEPTA" "$SEED" "$W/direct"
python3 -IB replay.py --hepta-root "$HEPTA" --runtime-root "$RUNTIME" \
  --commands "$W/direct" --work "$W/run" > "$W/observed.json"
cd "$W/run/fixture"
env -i PATH='' ../slot-query < ../request.json > ../actual.json
cmp ../actual.json ../reference.json
~~~

## Scope

Only use the generated, closed and checkpointed private database. SQLite's
immutable option assumes that no writer can change the database. The harness
accepts requests up to 4,096 bytes, canonical argument objects up to 1,024
bytes in sorted key order, and small fixture rows. The target and request key
use the catalog's restricted character set. The context is plain ASCII and
the artifact is stored as canonical JSON. The fixed executable reads one
request, emits a domain result or exits on rejection, and then terminates.

The request journal, authentication, process ownership, live WAL concurrency,
Rust transport and JSON-RPC reply framing remain outside the experiment.
It grants no execution or adoption authority. It does not qualify an installed
service, a complete native rewrite or a general MCP endpoint.
