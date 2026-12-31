# Reconstruct the Darwin session test from two source trees

Use the trusted Hepta commit `bd83e57e522d5717e22e8b2bd2aded9208f0caaa` as H
and run from hepta-runtime on Apple Silicon with Xcode command line tools.

```bash
bash experiments/hia_darwin_session_replay/run.sh "$H"
```

The two historical compressed test files need not be available. The 23-module
HIA command first rebuilds itself four times. Every image must match the pinned
unsigned and signed identities before use. The system Python adapter then uses
the reviewed Mac one-shot interface to reconstruct the same 412 requests and
answers. Only the previously checked host field in the targets reply is
normalized to its Linux value. The fixture includes the historical Linux image
identities as data. No Linux process runs during this reconstruction.

Both reconstructed byte streams must match their original fixed digests before
testing pipes. A discrepancy fails the check. The wire reference comes from the
published hashes and the 33 original plans. The original MCP client must then
obtain all expected results through stdio. A separate comparison checks the
session's binary replies against a separately built 22-module command, including
fragmentation, invalid requests, limits and terminal input.

Only the fixed local tools run. Generated application objects remain inert.
This test does not register an MCP server, change the installed daemon, sign
with a developer account or provision a phone. It assumes compatible system
code signing, Python, pipe and Mach-O behavior. A different system signature
requires independent review. This test does not relax the expected identity.
