# Native shared projection: fixed real-source experiment

This study closes the gap between the isolated Rust compiler and its three
original checkpoints. The inputs are previously published immutable archives;
no current host checkpoint, Library capability, or private dataset is uploaded.

The compiler source is unchanged from Runtime PR192 at
a9be98cc4e4be0ccc3c5bc91fe48c58b1908ce1a. The workflow checks the exact new
experiment source and rejects any change outside this study and its workflow
relative to that base. Rust 1.95.0 and the existing exact Cargo.lock are retained.

## Frozen sequence

1. Verify all three complete archive hashes and the pinned Python source bytes.
   Publish the execution protocol and binary identity before model computation.
2. Run at most one native compilation per original seed, in order 137, 311, 557.
   The native process has a 75-second wall limit and a separate CPU/memory cap.
   Preserve each completed result or failure. Never retry an interrupted fit.
3. Seal all three new native F32 selections before computing any Python reference.
4. Recompute the original V4 method from its fixed published source. This is new
   reference work: the unavailable historical raw V4 archives are not fabricated.
   Independently compare the factor-chain gradient, rank-16 frame projector,
   unrounded delta, final-F32 radius, every dev choice, selected index and scores.
   The numerical tolerances are those fixed by PR192.
5. Only if all three comparisons pass, seal all reference selections and decode
   the original seen-held members. Evaluate the new native bytes and the
   recomputed reference under the original dev/held joint gate.
6. Compare with hash-pinned historical BP128 aggregate metrics. No additional
   backpropagation training is performed. Check that its recorded parent metrics
   and its original quality decisions match the current evaluation function.

The archive files already contain the historical held member as opaque bytes
when downloaded. It is not extracted, decoded, or used by proposal generation
or reference selection. This is an already-seen held set, not a new blind test.

## Costs and limits

The native cohort uses three analytic gradients, 48 exact JVPs, three SVDs,
three eigensolves, three train contexts and twelve dev contexts. The new
reference and independent validation add up to six analytic gradients, 48 JVPs,
six SVDs, three eigensolves, nine train contexts and thirty dev contexts. Held
evaluation costs at most nine cached-head contexts, reusing identical native
and reference bytes. Every incomplete subprocess retains an unknown consumed
prefix and its upper-bound claim. There are zero new neural optimizer steps
and zero encoder forwards.

This is derivative-assisted compilation of a restricted local quadratic. It is
not gradient-free, not a global neural-network or NDU optimum, and not a claim
of financial profitability. No full encoder, HIP graph, live model write, MCP
transaction, deployment, or prospective quality gate is covered.

The workflow uploads only hash manifests, aggregate metrics, cost records and
failures. Arrays, model files, logits and the executable stay in the ephemeral
owned workspace. Public source plus exact input and output hashes permit a
separately accounted reconstruction. CI timing includes its own environment;
no equal-quality speedup against a historical hardware run is inferred.

## Run

Use NumPy 2.3.5, one BLAS thread and the Rust executable built from the frozen
compiler source. Each directory must be new and have an existing parent.

    python run.py --binary /exact/compiler --inputs /new/inputs \
      --output /new/work --summary /new/aggregate-output

The protocol is frozen before the first real run. Actual outcomes are recorded
separately, including failed numerical or quality gates.

The real-data workflow runs only when this research PR is first opened. Later
synchronize/reopen events and same-run attempts do not silently repeat the
cohort. Any necessary new research attempt must have its own explicit source
and preserved failure history.

## Preserved setup failure

PR195's workflow was rejected before jobs were created (run 46274008727).
The job-level env used an unsupported `runner` context. No native compiler,
reference, or held evaluation ran. The repaired workflow reads `$RUNNER_TEMP`
inside shell steps. The frozen experiment protocol, numerical implementation,
quality gates and first-opening-only trigger remain unchanged. The original
failure is retained in `PRE_EXECUTION_FAILURE.json` and the superseded PR.
