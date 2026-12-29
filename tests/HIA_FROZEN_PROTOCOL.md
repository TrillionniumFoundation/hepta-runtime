# Frozen-domain transport comparison

The [million-projection study](HIA_SCAN_HORIZON.md) measured a single
HIA request parser. This different test follows the same parser change
through the rest of the private SDK transport. Its input is a fresh
[protocol qualification](HIA_PROTOCOL.md), including the two handshake
messages and all twelve tools.

Run from the Runtime checkout with the same private Linux prerequisites.
The neighboring scan scripts, HIA editor, ASCII fragment and v3 protocol
reader must be present. Use a new private report destination.

```sh
python3 -IB tests/check_hia_frozen_protocol.py "$ROOT" "$DIRECT" "$CONTROLLER_FLAT" "$G3" > "$REPORT"
python3 -IB tests/check_hia_frozen_protocol.py --replay "$REPORT"
```

The driver runs the reference service once in a new temporary directory.
It retains exact in-memory application results from the successful private
qualification, closes the service and checks the captured transcript.
It uses the HIA editor to generate the changed source and checks the
assembled flat image against the executable bytes in its ELF object.

Each subsequent pass starts from a new transport session. Both parser
images receive the same raw request bytes. The driver compares every
descriptor, route, admitted argument and returned wire message. The
callback checks the tool and arguments and supplies the exact recorded
domain result. No adoption, rollback or other domain operation is
repeated.

The driver prechecks both mappings before twelve blocks of alternating
ABBA and BAAB order. A denotes the original parser and B the rewrite.
An arm contains an entire transport replay including both handshakes,
all native stages, new buffers, scratch resets, JSON processing and
byte comparisons. It excludes application computation and network I/O.
A gain on one parser does not imply a gain after these additional costs.

The enclosing child wall includes capture, replay validation, assembly,
both prechecks and all timed arms. Subtracting the timed arms yields the
other child costs. The recorded after-charge amount subtracts these other
costs once from the difference between the original and edited totals.
Positive values favor the edit. Negative values favor retention. The
third and tenth ordered paired gains expose block variability without
assuming independent client arrivals. The replay command checks the
arithmetic in a saved report. It cannot attest to the original timing.

The measurements describe a frozen callback in a private fixture.
They exclude earlier design work and do not measure deployment latency,
a production workload, changing application state or a Rust/C++ baseline.
