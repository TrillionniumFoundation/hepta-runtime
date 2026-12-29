# Optional supplied-object check

Use the same trusted local Hepta snapshot as the batch review with the
existing project environment containing Z3 4.15.4. The optional command
is `python3 -IB check_objects.py --hepta "$ROOT"`. The review itself
does not depend on the solver.

The script regenerates and hashes the objects, then submits immutable
Core bytes and object bytes to Hepta's existing
`validate_arm64_scalar_object`. The checker accepts two target labels
here, macOS ARM64 and Android ARM64. It reads the supplied object without
execution, reconstructs its instruction semantics and asks five queries.

1. The modeled caller conditions have at least one satisfying state.
2. No modeled stack access leaves the initialized private frame.
3. Integer callee state and the stack pointer are preserved.
4. Normal return reaches the restored link register.
5. The entire x0 result equals the zero-extended Core result.

For each target, the baseline and the specialized object must each pass
against their own Core. A third pairing checks the baseline Core against
the specialized object. It must fail on the result query, with different
actual and expected values. This is intentional. The specialized object
is not a general replacement. Its use for an opaque batch needs the
additional input check and the polynomial identity in the batch review.
The solver's machine-level counterexample may use arbitrary u32 values.
The separate byte-domain example in the batch trial demonstrates that
dropping the condition also fails on ordinary pixel data.

The checker retains its standard per-pair time budget. Unknown, unsupported,
timeout and unexpected results fail the trial. The summary retains the
input hashes, individual query hashes and results, checker and solver
identities. It does not contain raw models or an independently checkable
proof certificate. Recompute the queries with the trusted pinned software.
The result depends on the supplied-object decoder, its integer and stack
model, the Core semantics, caller assumptions, Python and Z3. This check
does not extend to other target labels, the byte finishing stage, linked
images, device execution or application safety.

[Observed results](objects.json) include four successful own-Core
comparisons and two refuted unconditional replacements.
