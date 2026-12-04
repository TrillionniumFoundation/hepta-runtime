# Public jobs audit: interruptible append candidate

This candidate must be reviewed and linked together with the matching inner
Hepta audit owner; the ordinary build and frozen comparisons remain unchanged.
The two sides lock the data inode, never either controller lease. A historical
writer that ignores that lock cannot safely share the sink.

Build the exact source projection without changing either checkout:

    python3 -I -S -B authoring/public_audit_await/author.py --hepta HEPTA_CHECKOUT --output NEW_OUTPUT

The command verifies all prior input identities, keeps the original five
operation admissions, regenerates the HIA input for slot 82, and applies the
mechanical assembly changes only to its new output. The original HIA program
must also reproduce byte for byte under the inverse change. Use this projection
with the native packer, not as a replacement for the original source gate.

The four request-owned audit words now occupy bytes 3888 through 3919 of the
unchanged 4096-byte node. The earlier offsets 2592 through 2623 collide with
the HIA service adapter's `PN_HIA_ACTIVE` field at 2608. The retained scheduler
alone does not contain that extension, so its successful projection cannot
validate the final composed layout.

After all public adapters have produced the final `combined.S`, validate the
whole assembly and feed the returned guarded file to the same native build:

    python3 -I -S -B authoring/public_audit_await/node_layout.py \
      --assembly BUILD/combined.S --output BUILD/combined-guarded.S \
      --report BUILD/task-node-layout.json

The checker verifies the complete declared byte ranges, including 64-byte
descriptors, 128/320-byte descriptor and continuation arrays, and the Scope
context. It rejects aliases, repeated definitions, incomplete extensions,
unknown field widths, nonliteral offsets, misalignment and node overflow. The
assembler freezes the checked symbols with `.equiv` and retains their final
offsets without adding executable instructions. This also rejects a temporary
reassignment that would restore the expected value after encoding a bad access.
New task fields require an explicit width review. This check
does not validate arbitrary pointer arithmetic or replace native execution.

The HIA append owner retries flock on the original inode with LOCK_NB. It
yields at contention, at successful acquisition before writing, and once more
after a complete durable append and unlock. Effect 25 carries zero arguments.
The Linux carrier issues a same-thread, one-use generation tied to the exact
pending HIA frame. Request detachment owns the original slot 73 and slot 82
continuations; another request can make progress without borrowing that
context. Cancellation closes the parked audit, never starts SSH, and never
publishes the requested remote file. Before the first write it leaves the sink
unchanged; after the durable boundary it retains the complete audit row. A
partially written row is not acknowledged or overwritten; the cooperative
writers preserve it for explicit recovery. Cancellation cannot interrupt a
kernel write or sync midway and then claim this transaction never started.

The original public regression is scoped to the retained public249 image: ordinary
JSON-RPC stdio, multiple pending writers, selective cancellation, actual private
OpenSSH release, EOF, torn refusal, and cancellation after acquisition or durable
sync. These are not the new public325, live-provider, power-loss, or mixed-rollout
qualifications. Automatic recovery and retry after missing durable acknowledgement
are separate unmet gates.
