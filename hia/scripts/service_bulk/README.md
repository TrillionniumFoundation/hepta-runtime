# Explicit complete-range fill projection

`project_buffer_fill_range.py` applies after the explicit word64 projection. Its
input and output are verified Core v8. `project(checked)` returns the complete
verified document and a reversible operation map. `restore(projected, proof)`
checks the complete helper and both canonical document hashes;
`verify_projection(original, projected, proof)` independently recomputes the
entire deterministic transform.

The original `buffer.fill_range(mutbuf, usize, usize, u8)` becomes a call with a
fresh unused u64 result. One typed helper first checks `offset <= extent`, then
`count <= extent - offset`, and only then starts its byte loop. Empty ranges
still require a valid offset. A failed check reaches the existing bounds trap
through a checked store at exactly the extent, before any target byte is written.
Offsets and loop arithmetic remain usize; comparisons use explicit lossless u64
casts for the admitted x86-64 profile. Original effects, functions, loans,
operations and recursive SCCs survive the complete inverse. Original callers
must already declare read/write/trap; this profile refuses to widen them.

Each transformed document adds one six-block, 19-operation helper. Original
native limits remain unchanged. Consumers must measure the actual post-word64,
post-fill module inventory. Additional calls and iterations change fuel,
call-depth and execution time, so source equivalence does not confer a native
budget, cold bootstrap or production-route qualification.

From the directory containing these files, with the exact Hepta checkout on
`PYTHONPATH`, run `python -B -m unittest -v test_buffer_fill_range`. The 14 controls
include 866 VM boundary combinations, four prior-write rejection cases, complete
byte observations, original bounds traps, fresh identifiers, recursive SCC
retention, effect refusal and altered proof/helper/source rejection.

The initial source qualification used Hepta
`38912cb133b9b5dc8a1ac3710f849cd1d5d408c2`. All 17 complete request-audit sources
passed word64 projection, this fill projection, and the unchanged four-module
SCC admission. They contain 47 fill instructions in total. These observations
execute no native target and do not transfer qualification to another source
tree. Runtime must separately retain its combined word64/fill inverse and
actually compile and qualify each selected complete component.
