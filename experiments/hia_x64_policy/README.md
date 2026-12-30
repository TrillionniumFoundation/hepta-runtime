# Client-side HIA rewrites with live MCP and two semantic checks

A local agent can submit a [job](job.json) containing original HIA, up to
three proposed edits and a size policy. [policy.py](policy.py) adds one
deterministic affine rewrite computed from the actual input. It asks the
[standalone Rust server](../hia_x64_mcp/README.md) to assemble each admitted
program, checks the resulting ELF, and returns a decision with source,
digests and byte counts. The server and native emitter stay unchanged.
There is no model API call, slot access, deployment or execution of the
generated object.

## Reproduce offline

Use a trusted Linux x86-64 workspace, Python 3.12, `z3-solver==4.15.4.0`
and the dependencies of the sibling MCP experiment. Follow its build
instructions first. Set `SERVER` to the absolute path of the reviewed
`session/server`, `SERVER_SHA256` to that build's independently recorded
SHA-256, and `HEPTA` to a clean checkout of
[Hepta b02a624](https://github.com/TrillionniumFoundation/Hepta/commit/b02a624f1e3d387968b826433644f0ba6c47061b).
These are trusted launch settings. Keep the workspace private and exclusive,
with no `HEPTA_HIA_*` selectors. From this directory run the following.

~~~sh
set -eu
umask 077
out=$(mktemp -d)
run_policy() {
  python3 -IB policy.py --hepta-root "$HEPTA" --server "$SERVER" \
    --server-sha256 "$SERVER_SHA256" "$@"
}
run_policy < job.json > "$out/decision.json"
run_policy --demo > "$out/demo.json"
diff -u observed.json "$out/demo.json"
run_policy --demo --queries > "$out/queries.json"
python3 -IB recheck.py < "$out/queries.json"
~~~

A different trusted server build can have a different executable digest.
Review that difference separately before comparing results. The client pins
the transport and assembly parser files, the tool bundle and the ELF emitter.
The original checkout and its remaining dependencies must also be trusted.
Each invocation opens a fresh stdio session, initializes, lists the tools,
calls `hia_x64_describe`, then requests `hia_x64_assemble` in `elf` mode. It
checks source identity, every page, the full SHA-256 and the server exit.
No recorded wire message or object is used as input.

## Scope of the decision

* The job fits in 65,536 bytes. Each source uses at most 8,192 ASCII bytes
  in the exact form shown in [job.json](job.json), one pure v2/v8 exported
  function, one block and at most 48 operations. One to eight positional
  arguments and the single result have the same type, either u8 or u32.
  Only constants, wrapping add/subtract and wrapping multiplication by a
  literal value are supported. The symbol, arity and types must be preserved.
* [source.py](source.py) collects coefficients modulo the scalar width to
  build an edit. A separate interpreter reads Hepta's verified Core for
  both versions and builds bit-vector expressions directly from its ops.
* [machine.py](machine.py) validates this emitter's exact single-export
  relocation-free ET_REL layout and decodes all of the SysV wrapper and
  callee. It checks entry binding, call target, stack frames, slot accesses,
  input/result masks and returns. It symbolically evaluates the actual
  instructions. Unknown layouts or instructions end the run.
* For original and candidate, Z3 checks if the Core return can differ from
  the full RAX result. Two more queries compare original and candidate Core
  values and their decoded machine results. Each query allows arbitrary
  64-bit argument words, including unused high bits. UNSAT for all four
  establishes return-value equivalence for every input under these models.
  A differing edit gets a witness. A source/object disagreement, solver
  timeout or protocol failure aborts the decision.
* Eligible edits must meet `minimum_saving` in actual `text_bytes` or
  `object_bytes`, the stack limit below wrapper entry and, when requested,
  a cap on the number of Core multiplications at the original count.
  These are replacement gates. Keeping the baseline makes no new claim
  about its budget. Rank by size, then stack, then candidate name. Each
  selection or rollback reassembles the exact bytes before changing the
  in-memory choice. `active_source` reflects rollback. No file is installed.

## Recorded run

[scenarios.py](scenarios.py) made 39 JSON-RPC requests across 12 cases.
[observed.json](observed.json) records original and computed fold sizes in
that order. The external-edit case also records the selected alternative.

| Example | .text before → after | ELF before → after | Decision |
|---|---:|---:|---|
| Split the live u8 example into two additions, then fold | 172 → 146 | 832 → 808 | Select |
| u32 triple with a 10-byte savings threshold | 144 → 132 | 800 → 792 | Select for .text, retain for ELF |
| Padded triple with no additional multiplication | 163 → 144 | 824 → 800 | Select submitted edit over smaller fold |
| Eight u32 inputs including two stack arguments | 484 → 414 | 1144 → 1072 | Select |
| Cancel a term modulo 256 and return the other input | 223 → 150 | 880 → 808 | Select |

The suite also exercises no improvement, stack refusal, signature change,
unsupported checked arithmetic, a constant result and rollback.
Of 55 disequality checks, 52 were UNSAT and three were SAT. A smaller,
stale `x+50` edit disagreed with `x+51` both in Core and in decoded ELF.
Deliberately pairing the current Core with the genuine old object also
produced a counterexample. At zero the expected result was 51 and the
actual result was 50.

[recheck.py](recheck.py) re-solves 31 distinct SMT-LIB queries from a
freshly generated local report and checks the digests and counts. This
uses the same solver and does not certify the model or reconstruct it
from bytes. Full replay requires the live run above. The argument assumes
a conforming SysV caller, live stack and argument storage, ordinary x86-64
instruction semantics, faithful Core/ELF interpreters and a sound solver.
It covers scalar returns for the examined artifacts only. It leaves
linking, timing, side channels, general memory safety, other targets,
throughput and production authorization outside the claim.
