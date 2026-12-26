# Replaying the HIA selector through the native compiler

This Linux x86-64 check uses a clean source pair and the **original** successful
cold report and B3 compiler image for that Hepta checkout. Obtain both digests
through a trusted channel. A copied receipt cannot authenticate its own origin.
Keep the report private because it can contain local paths and process details.

Use the Runtime checkout that selects the reviewed Hepta source in
`config/hia-source-pair.json`. Run from the Runtime root with a trusted Python
3.12 or newer, GNU cc and binutils, procfs, memfd sealing and Linux process
ownership support. The example assumes the original inputs are stored in an
external directory named `../evidence`. The two SHA-256 values shown are specific
to the retained run on Hepta `46d9136b1764351053d092ed17b5525b01f2be59`.
That example is reproducible at Runtime revision
`8905d1578b04078c78391867e5159b5d65bc933d`. For the current Runtime pair,
check out the commit named by `hepta_source_sha` and replay
`tools/replay_hia_selfhost_cold.py --output ../evidence/cold.json` from that
Hepta checkout. Require all 11 checks and use the new independently measured
report digest in the command below. Never reuse a previous report as proof of
a new source checkout.

```sh
python3 -I -S -B scripts/test_hia_selfhost_selector.py
env -i PATH=/usr/bin:/bin LANG=C.UTF-8 "$(command -v python3)" -I -S -B \
  scripts/qualify_hia_selfhost_selector.py \
  --hepta-root ../Hepta \
  --compiler ../evidence/B3.image.bin \
  --compiler-sha256 b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96 \
  --cold-report ../evidence/cold.json \
  --cold-report-sha256 8e7d907c5eb7b58244484f2159e5e94cc30f1605d64b5369a6623a714b990b4b
```

The script checks the source pair and default Worker before and after the run.
The existing Hepta cold gate checks the complete source closure and all eleven
checks. The script also checks the original owner cleanup, fixed point and
modified-source sequence. It rebuilds the native JSON-to-ELF compiler in a
private temporary directory, checks the frontend, packer, executable and
manifest, then submits the fixed `choose.hepta` Core via the explicit selfhost
backend. An incorrect manifest pin must fail before compiler invocation or
output publication.

The tested B3 emits a 1,624-byte object with SHA-256
`ab1dd7efc6f268707d661f4842360fa39a224bdec5cdb6aa19b5195c9233ed05`.
A separate C caller links that object and runs exactly 155 cases. The complete
968-byte relocation-free HIA text must occur once in a read-execute load
segment. The full C executable digest may vary by host toolchain. Each u64
return is checked against both the VM and the integer policy oracle. The JSON
summary contains digests and scoped results, omitting private paths.

This is a finite execution check. The direct CMOV implementation's SMT
result does not transfer to this distinct selfhost object. Source admission,
process control, the comparison oracle and publication remain hosted. The
check grants no MCP, deployment or adoption authority.

## All-input check on the B3 machine text

The independent proof runs separately from the invocation test. Use the same
qualification command above with the extra flag `--include-object`, redirecting
the JSON output to an external file such as `../evidence/selector.json`.
Only that flag includes the exact public selector object as hexadecimal.
The proof uses a trusted isolated Python environment with z3-solver 4.15.4.
The executable path in each command should resolve to that environment.

```sh
env -i PATH=/usr/bin:/bin LANG=C.UTF-8 "$(command -v python3)" -I -B \
  scripts/prove_hia_selfhost_selector.py --hepta-root ../Hepta < ../evidence/selector.json
python3 -I -B scripts/test_hia_selector_proof.py ../Hepta < ../evidence/selector.json
```

The checker ignores the invocation report's verdict. It independently checks
the object, text, export, Core and source pins. It never executes supplied bytes.
The model starts at offset 869, calls the private body at zero and returns
through the wrapper. All 968 bytes and 176 instructions must be covered once.
Every data access is a checked eight-byte slot. Saved frame pointers and return
slots are excluded. An unconstrained word models the initial stack probe.
The only condition consumers are exact adjacent CMP / SETcc AL / MOVZX EAX,AL
and TEST / CMOVNE forms. The instruction subset cannot modify any other
callee-saved register. The original production decoder remains unchanged.

The solver found both disagreement queries unsatisfiable for six arbitrary
64-bit input words. The first compares Core to an independent 66-bit cost
objective. The second compares the decoded B3 return to Core, including Core
coverage and absence of aborts. The second query SHA-256 was
`e940136e6f1bb156e5f120dafbf627bb5864ccf74f8ef6b1b070b2285d081c92`.
Seven controls cover complete decoding, refusal and a well-formed wrong result.
When the leaf result immediate changes from 2 to 3, the decoder still models
the stream and exposes the difference on inputs (100, 50, 20, 0, 0, 1).

This conclusion assumes the reviewed Python semantics, solver, SysV AMD64
entry contract with RSP equal to 8 modulo 16, a valid caller return, 1,336
private readable and writable stack bytes below entry with no address wrap,
immutable executable text, normal CPU operation and no asynchronous interference.
It applies only to this object and function. No proof covers the C caller,
the live loader, the compiler in general, side channels or the operating system.
The two checks keep their own results and grant no execution or adoption rights.

### Additional checks

The explicit data access counts (50 reads, 39 writes) omit stack control
operations. PUSH, CALL, LEAVE and RET account for four additional reads and
three writes. The last RET reads a separate valid eight-byte caller return
slot at the initial RSP. The caller's RBP and return address must be preserved.

From the Runtime root, use the same input report with the script below.
It independently checks GNU binutils output against each original instruction
byte, simulates the call stack, models AL and MOVZX separately, and compares
the return directly to a 65-bit arithmetic objective. This path requires
GNU readelf and objdump (tested with 2.44) and the same pinned Z3.

```sh
python3 -I -B experiments/hia_selector_proof/independent.py < ../evidence/selector.json
```

For a separate solver implementation, run the following with cvc5 1.3.1.
The stored SMT-LIB formulas are fixed to this example. Match their digests
to the two original proof reports before relying on the replay for a build.

```sh
python3 -I -B experiments/hia_selector_proof/replay.py
python3 -B -m unittest experiments.hia_selector_proof.test_replay
```

| Query | Compared terms | Z3 4.15.4 | cvc5 1.3.1 |
| --- | --- | --- | --- |
| machine | Decoded B3 text and verified Core | unsat | unsat |
| policy | Core and 66-bit cost objective | unsat | unsat |
| direct | GNU disassembly model and 65-bit cost objective | unsat | unsat |

Both solvers consume the same three formulas. Solver agreement does not certify
the model or provide a separately checked proof term. This release includes a
satisfiable control, input identity checks and rejection of incomplete queries.
