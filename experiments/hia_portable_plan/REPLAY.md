# Replaying the offline plan without Python

Use Node.js 18 or newer, `replay.mjs`, `cover.hepta`, `evidence.json`
and the same existing Hepta snapshot as the main trial. No project code
is imported from that snapshot. The script reads 22 pinned files as
data. It requires no npm packages, compiler, Python interpreter, network
access, devices or running services.

```sh
node replay.mjs trial "$ROOT"
node replay.mjs describe "$ROOT"
```

`plan` and `recheck` accept the same request and replay pair on standard
input as the Python CLI. The planner emits the same canonical ASCII JSON
line for each valid describe, plan or recheck operation. A receipt from
either host can be submitted to the other with its original request.
The Node reader checks duplicate decoded keys, bounds input to 128 KiB
and accepts only the integer spellings and ASCII fields used by this
protocol. Invalid requests produce `rejected` with exit status 2.

The Node path projects two pinned v2 texts to Core and checks both Core
hashes. It interprets only the admitted planner's instructions. Each
decision enters the HIA `f0` buffer function with eight bytes. A separate
dynamic program constructs all distinct unions of one allowed bit per
slot and checks the HIA answer against the minimum. The
Python trial calls the scalar HIA `cover` function through Hepta and
enumerates nonempty candidate masks for its reference answer.

The Node trial checks the Python trial's recorded manifest, decision and
vector digests. It also checks all 256 byte widths, three malformed frame
sizes and extra duplicate-key and numeric representation controls.
The fixed `describe` examples have the following `report_sha256` values.

| Example | Report SHA-256 |
| --- | --- |
| scalar | `5c2cff0c447b27dd91a60ab6348fabceb9e6f31cfccd1e92bf10de8d0957157c` |
| mix | `e8075c3b3f1e4144a198df82ae891fbce3b18afe7ed608843de87b2e36dde802` |

The reference interpreter covers the pinned program only. This check
does not execute native machine code or establish a new platform
observation. As in the Python trial, all proposals are advisory. The
extra main and Runtime projection file checks remain optional in the
Python trial. Node uses their pinned values in the evidence sheet.

[Node replay](node.json) matched the Python decision and vector digests.
On Linux both describe responses matched byte for byte. For each of
the two examples the Python and Node plan responses were identical
and each implementation rechecked the other's response.
