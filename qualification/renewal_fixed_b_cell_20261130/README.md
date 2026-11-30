# Native source-derived fixed-B Q147 policy cells

This isolated Rust crate closes one specific gap: it constructs the original inner and outer Q147 halfspaces from existing opaque native `CompleteGraph` / `ExactEnvelope` objects and the same parent's complete 196-word head. It accepts no caller H, scores, UB action array, matrix or certificate. It leaves the original Runtime routes and root Cargo identity unchanged.

`derive(pairs, checkpoint_json, &mut work)` returns an opaque `FixedBCell`. Its sparse row records retain an exact dyadic numerator **and the non-power-of-two denominator `2^53 - 98`**. The exact inner and outer bounds are separately enclosed by directed F64 words. `dense_row(index)` generates the 147 coefficients from the bound graph when needed. All outward numerical words use little-endian hexadecimal strings; the API does not route parameter words through lossy JSON integer representations.

The original radius is half the Q147 norm. B49 remains a fixed source dependency. The constructor recomputes positive reachability for the envelope's canonical optimal actions, binds all graph/envelope/source identities, omits only checked fixed-terminal relations, and handles first-index ties using the original exact `1e-8` inner margin. See [THEORY.md](THEORY.md) for equations, rounding boundaries and conditions.

## Remaining boundaries

This is a conditional mathematical component. It does not authenticate the external source owner or current floating environment. It does not replace the original native host-tanh/host-exp graph with the separate FMA graph and does not upgrade the original Python/native strict 0/5 result. It does not run a QP, round a candidate, check a final stored head's actual argmax, materialize a checkpoint, invoke the retained inverse, or grant a write/adoption permission. A future bridge must supply the already-authorized opaque source, enforce the same numerical profile, and independently validate final stored F64 words and complete protected model bytes.

The existing source-owned single-bias planner and retained transaction remain separate. A cell for one canonical optimal support is neither a complete search over all optimal supports nor a proof of global Q147/NDU optimality. Resource or arithmetic failure yields no cell and no infeasibility claim.

## Qualification

The dedicated workflow pins Rust 1.95.0, all new source bytes, unchanged original Python modules, and the inherited source graph/envelope/arithmetic implementation. It checks official formatting, locked all-target compilation, Clippy, eight public controls, then the unchanged original Python `Fraction` construction. Only two public manufactured graph contexts are generated; their actual hidden/head counts and exact-envelope work are retained. Negative identity/cap controls reuse those graphs. No original checkpoint, gradient, optimizer or training call is authorized by this workflow.

The reference fixture carries all generated graph edges, H49, fixed terminal scores, canonical actions and Rust rows. Python independently compares the full 147 coefficients, positive support, original radius, exact rational inner/outer bounds and each directed F64 word. This uses original `policy_cell.py` and `exact_dag_certificate.py` from public `hepta-private-ci@d5ac23486df84994db2f779a95e54da0455dc0fe`, copied unchanged with their complete hashes authenticated before import. It does not mock the old mathematical functions.

The fixed caps are 32 worlds, 20,000 total nodes, 100,000 sparse rows, 8,192-bit coefficients, 50 million attempted exact operations, 16 MiB retained numerator coefficient payloads, 32 MiB canonical hash stream, and a shared cooperative deadline of at most 60 seconds. The coefficient payload limit is not a total-process memory cap. Existing graphs and vector/object overhead are excluded explicitly. Each failed command and work prefix is retained; compilation cost is recorded separately from source graph work. `COMMAND_RESULT.json` records complete waited child CPU only after the child is reaped, and remains distinct from external process ownership qualification.

At initial publication, all native controls and original-reference comparison are pending. Subsequent evidence must preserve initial failures and state the exact tested source commit. Manufacturing controls never become an original-checkpoint result.
