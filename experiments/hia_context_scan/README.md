# Let an agent propose a byte-counting implementation through MCP

The application requests LF and non-continuation byte counts together. A
single logical call takes at most 65,535 bytes. It returns the LF count
in the low half of a u32 and the other count in its high half. The
caller must keep the declared slice valid and stable. Larger documents
need splitting as in the [driver](https://github.com/TrillionniumFoundation/Hepta/blob/a50e93966ca1279e515437187064c3f096751731/experiments/hia_agent_scan/batch.c).

[select_scan.py](select_scan.py) is a client on the same host as the
[static assembler service](../hia_static_mcp). Its only admitted source
is the reviewed, portable-within-x86-64 paired scanning template p1.
An agent supplies a JSON list of jobs. For each propose action it chooses
a context (files, stream or snippets) and a width (1, 2 or 4 groups of
64 bytes). It can also request baseline or rollback. This is one narrow
optimization experiment. It does not represent arbitrary user functions,
automatic model invocation or a production update mechanism.

1. The client validates the installed service, checks proof report
   identities, starts the stdio session and discovers all eight modes.
   It reassembles and hashes the exact baseline at every decision.
2. The caller submits a proposed width. Only the calibrated width for
   this context, matching CPU model and features, is eligible. The
   experimental thresholds are at least 16 of 20 paired timing wins
   and at least 5% lower median time than the ordinary p1 object.
   Untuned combinations, other CPU models and missing features keep p1.
   An artifact or protocol discrepancy aborts the invocation.
3. On the first eligible request the client sends the reviewed HIA
   specializer to exec-wide over MCP, retrieves the pages, and requires
   the exact preapproved executable SHA-256. That HIA build tool alone
   runs locally with empty environment and fixed binary input framing.
   The returned ELF object must have the approved identity for the width.
4. The active choice is an in-memory digest. Baseline and rollback both
   regenerate the original bytes. The optional --object-hex argument
   returns the bytes of each decision as data. No chosen object is run,
   installed, deployed or written on top of another version.

## Replay

Use a private trusted Linux x86-64 host with CPython 3.12. Install the
[specific static MCP package](../hia_static_mcp/release.json) in a new
private directory. Set SERVER to its hia-mcp executable. BASE is Hepta
13127fd. E is the experiments directory in
[Hepta a50e939](https://github.com/TrillionniumFoundation/Hepta/tree/a50e93966ca1279e515437187064c3f096751731/experiments).
Run in this directory.

~~~sh
set -euo pipefail
umask 077
work=$(mktemp -d)
python3 -IB "$E/hia_agent_scan/propose.py" 1 > "$work/p1.hepta"
python3 -IB select_scan.py --hepta "$BASE" --experiments "$E" \
  --server "$SERVER" --source "$work/p1.hepta" <requests.json >"$work/result.json"
~~~

The [reference session](observed.json) has 12 RPC requests, three
accepted candidates, two rollbacks, an initial baseline and one
uncalibrated choice. All three accelerated cases use the same CPU
model and are effectively x86-64 host-local. A different processor
can legitimately yield only baseline outputs. The client checks
pinned report files. The [underlying proofs](https://github.com/TrillionniumFoundation/Hepta/tree/a50e93966ca1279e515437187064c3f096751731/experiments/hia_mask_model)
are verified separately.

[calibrate.py](calibrate.py) consumes the ordinary, tuned and HIA vector
directories from the Hepta experiment. Reusing the same confirmation
corpus here calibrates the policy. It provides no fresh independent
evaluation. Times include the batch driver and recombination. Discovery,
compilation, IPC, and artifact checking are outside the timer. Never
interpret these ratios as end-to-end per-request speedups. A repeat is
expected to produce a different timing record. The original calibration
is pinned by the client.

~~~sh
taskset -c "$CPU" python3 -IB calibrate.py "$BASE" "$E/hia_agent_scan" \
  "$E/hia_mask_scan" "$ORDINARY" "$TUNED" "$VECTOR" > "$work/calibration.json"
~~~
