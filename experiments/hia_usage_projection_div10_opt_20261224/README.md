# Context-guided native HIA decimal optimization

This is a separately selected candidate for the exact private usage JSON
projection from Runtime #602. It changes only the HIA source div10
algorithm: the original 64-iteration binary division is replaced with
a fixed shift/add approximation and an exact one-digit correction.
No compiler, runtime route, ABI, output schema, authorization, or limit
is changed. The predecessor remains available; there is no default
activation or production claim.

The independent Z3 QF_LIA checks cover all unsigned 64-bit inputs: no
intermediate sum/shift range overflow, residual in 0..19, exact floor
division after correction and exact final remainder. Three UNSAT
arithmetical obligations pass; two deliberately wrong source formulas
(missing correction and missing high-range refinement) are SAT. These
are source-level algebraic lemmas, not whole compiler/machine-code proof.

The exact same original #599 Rust oracle is reused. The source is
actually compiled independently through Direct and historical B2; each
executes the full preceding 218-row corpus including 390 exact outputs,
195 one-byte short refusals, 23 original explicit refusals, 103 invalid
private envelope refusals, and the true SDK 65,536-byte boundary. No
old B2 cap is enlarged.

Paired benchmark: exact baseline and optimized image hashes, same
process, same preallocated spans, identical actual original Rust
outputs, seven alternating AB/BA pairs per bounded workload; process
CPU time and wall time observed. Four workloads per backend: empty
map wide values, 15 tools, 128 tools, exact 65,536-byte SDK wire.
All output bytes and canaries preserved. The tested speedup is specific
to this native HIA JSON projection source algorithm and host, not
Rust/C++ parity, a universal optimizer claim or a full service timing.
Other jobs were running on the same host; process CPU and paired order
reduce but do not eliminate all timing variation.

See proof-summary.json, summary.json and benchmark-summary.json.
Run generate.py, qualify.py and benchmark.py with the exact same
previous #602 original oracle and native images. Source and benchmark
test inputs are synthetic trusted facts, not actual archived requests.
