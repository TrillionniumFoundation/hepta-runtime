# New36-case functional gate — not yet admitted or executed

This plan is only for hia_bellman_rawmass_f64_potential_v1. The completed secant32 is not repeated.
rawmass_cases.py fixes20 valid-input semantic cases and16 preflight refusals.
Fixture construction, reference invocation, assembly parse, compilation and native counts are currently zero.

Semantic coverage: lower/upper terminal signs and zero; signed zero; minimum subnormal;
negative potential and child; fee cancellation; continuation refusal;
minimum exact product grid bit; full mantissa carries at shifts63/64;
maximum finite product; exact large cancellation; signed three-term expression;
degree64 with192 same-sign maximal products; full three-node DAG;
distinct per-edge fees; simultaneous MAX_N1536/MAX_EDGES16384.
The reference decodes full F64 integers and uses Python bigint products independently
of the native53x53 split. All output and workspace bytes must match. A separately
declared semantic pass Boolean must also match, not merely two equal implementations.

Refusals: magic, direction, node/edge caps, truncation, expected commitment,
short output, nonfinite potential, negative mass, negative fee, zero total mass,
backward child, illegal mask, broken CSR, incorrect child tick, and nonzero
continuation reward. Every refusal preserves the entire output sentinel and canaries.
All input/header mappings are readonly; full u64 return, mapping and readback
receipts are mandatory. One hostile caller MXCSR case will test operational
preservation; no FP arithmetic or rounding claim is used by this integer kernel.

Proposed closed execution: one HIA parse; two actual emits because compile wrapper
emits internally; one compile wrapper and one ELF link; one ELF load;
exactly36 target calls and36 independent references; zero external helper calls,
old qualifiers, model, Actor, DP, solver, training or MCP.
The original envelope is retained as a proposal:30s final CPU,45s worker wall,
55s outer,1GiB worker address space and1MiB per buffer. Actual compiler52 closure,
host pins, complete export list, call counters, fixture byte totals, output caps,
driver/launcher and request must be frozen before root admission.
This source plan creates no execution request. A failure or unknown preserves
its exact claim and evidence without an automatic retry or enlarged budget.
