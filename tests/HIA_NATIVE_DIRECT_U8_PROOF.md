# Supplied-object semantic checks

The [direct unsigned-byte fixture](HIA_NATIVE_SDK.md) exercises three
HIA assembly v2 programs on real input bytes. This additional check uses
the project's existing Safe Core verifier and its pinned Z3 4.15.4.
Use the same trusted Hepta checkout, G3 ELF-profile agent and isolated
Python environment with the project solver already installed.

```bash
set -eu
umask 077
mkdir -m 700 "$TRIAL"
env -i PATH=/usr/bin:/bin HOME="$TRIAL" TMPDIR="$TRIAL" \
  LANG=C.UTF-8 LC_ALL=C.UTF-8 "$PYTHON" -IB tests/check_hia_native_direct_u8_proof.py \
  "$ROOT" "$COLD/service/bootstrap/private/g3/elf"
```

The reference is a two-operation unsigned-byte Core v8 specification
of wrapping addition by seven. Its digest must stay identical in the
first three checks. The baseline object contains the entire original
redundant implementation. The source AST of that long implementation
is outside this proof. The object, wrapper, internal call and final
linked image enter the model in full. This test uses the closed GNU ld
layout required by the checker. Its linked-image digests describe these
fresh links, independent of those in the separate ctypes execution trial.

| Supplied implementation | Reference | Required outcome |
| --- | --- | --- |
| Redundant addition | x + 7 modulo 256 | All five obligations met |
| Short addition | x + 7 modulo 256 | All five obligations met |
| Incorrect rewrite | x + 7 modulo 256 | Final refinement refuted with a witness |
| Same incorrect rewrite | x + 8 modulo 256 | All five obligations met |

The script checks scope, exact subject identities, query digests, solver
outcomes and the negative witness. It uses the original checker limits
and a fresh temporary query directory per comparison. Unknown, unsupported,
timed-out or missing-solver outcomes cannot pass. It loads none of the
linked libraries. The result is conditional on the checker models and
reported assumptions, including correct loader behavior. It supplies
no whole-ISA, physical-machine or general language safety guarantee.
