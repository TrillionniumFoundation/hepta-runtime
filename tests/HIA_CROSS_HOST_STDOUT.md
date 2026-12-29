# Controller shutdown after a timed-out observation

The Hepta client can hold a bound `HIA_OPERATION_UNKNOWN` reply while it
waits for the same owner. If the next observation misses its deadline,
the client returns that original unknown result. A reply to the last
written request can still be in the pipe. Waiting for process exit before
reading the pipe leaves those bytes outside the recorded protocol and
can block the writer if the pipe fills.

The optional `hia_cross_host_stdout.py` entry point uses the frozen
[two-host observer](hia_cross_host_lifecycle.py) and, for `--mode arm64`,
the [ARM64 scene](hia_arm64_host_pair.py). Both source digests are checked.
For a **new** private trial use this entry point with the same arguments
as the relevant observer. Its digest differs from the original. Never
switch drivers on an existing campaign.

On shutdown the controller reads until EOF while the peer can still
write. The read and wait share the original ten-second budget. The
buffer is limited to 4 MiB. A completed scene still requires clean
stdout. An already incomplete scene may record a single late JSON-RPC
frame only when all of the following hold.

* The observation timed out after fully writing the exact previous HIA
  request with the next integer RPC ID.
* The previous result carried a bound unknown operation, the
  `observe_original` instruction and matching text and structured content.
* The entire late result equals the previous result. Only the RPC ID
  advances. It is a complete newline-delimited frame with unique fields.
* The controller exits successfully and the pipe reaches EOF.

The private session records the late request, response and wire digest
separately. The original protocol remains intact. The campaign remains
`INCOMPLETE`. This grants no business success, retry, replacement,
retirement or activation. A changed operation, extra response or late
success still fails the shutdown check.

## Local reproduction

Use the transport in Hepta
`a1cba585fe93d51a3e2c8131bbfc5f362cd1b52b`. The test verifies its digest,
starts a local Python pipe peer and sends no network or Worker requests.
The peer waits for EOF on stdin before writing its final reply. This
reproduces the old unconsumed frame without depending on network timing.
The large-frame control also covers writes larger than a typical pipe.

```bash
python3 -IB tests/test_hia_cross_host_lifecycle.py
python3 -IB tests/check_hia_cross_host_stdout.py "$HEPTA"
```

In the earlier interrupted Android test the controller exited with code
zero and 1,327 unconsumed bytes. Its last five recorded owner observations
had equal results, each with a canonical response of that size. The
original observer did not retain the tail, so its contents cannot be
inferred. The macOS test left no trailing bytes. Both records retain
unknown launch outcomes.
