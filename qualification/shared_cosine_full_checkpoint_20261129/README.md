# Complete checkpoint storage and cached F32 qualification

The earlier native compiler has generated and qualified the three original
research heads. Its proposed bytes were held separately from the PyTorch ZIP
container. This study adds a fixed-parent storage writer and independently
checks the result through PyTorch's weights-only loader.

## Source and scope

The writer admits only the three complete original checkpoint hashes already
authenticated by the source adapter. It rechecks the actual original storage,
the selected head SHA, and the exact represented F32 radius 25*||delta||²<=||W0||².
It transposes the 96 by 256 proposal into the original 256 by 96 storage and
changes only that payload and its ZIP CRC fields. It preserves all other bytes,
including model metadata, pickle bytes, offsets, padding and the ZIP64 tail.
ZIP CRC fields are container bookkeeping and are explicitly included among
the allowed changes. This is not a general-purpose pickle editor.

The inverse requires the authenticated original, a complete child hash, and
byte equality with the unique reconstructed admitted edit. It creates a new
restored file; it does not overwrite the parent or a production model.

## Frozen actual-source sequence

1. Fetch the already-published, hash-pinned archives using the previous source
   reader. Verify KEEP writes for all three full containers and load each
   original with PyTorch 2.6.0+cpu and weights_only=True. A loader failure stops
   the study before any native candidate reconstruction.
2. Reconstruct each already-sealed native head exactly once. Each result must
   match the original candidate SHA from the successful PR196 execution.
   This is counted new computation, not free recovery: three analytic gradients,
   48 JVPs, three SVDs, three eigensolves and twelve dev contexts.
3. Create each candidate .pt and restored .pt with the Rust writer, read their
   actual bytes, and seal all container hashes.
4. Independently verify ZIP members/CRCs and load original, candidate and restored
   checkpoints. Compare every tensor key, shape, dtype, stride, storage offset,
   alias group and protected tensor byte. The loaded changed tensor must equal
   the selected F32 head with the correct transpose.
5. Using the actual loaded weight, compare CPU PyTorch F32 and independent
   NumPy F64 implementations of the complete two-sided cached shared-head
   function. Evaluate both parent and candidate on fixed DEV and already-seen
   HELD. Report all score errors, argmax disagreements and original quality gates.

The predeclared backend tolerance is 1e-4 maximum logit difference and 1e-5
mean NLL difference. Exact argmax agreement is separately required. These are
empirical backend qualification tolerances, not analytic error enclosures.
Prior F64 aggregate metrics must remain within 1e-9. No candidate is selected
again, and no tolerance is changed after a failure.

## Work and limits

At most nine writer invocations, twelve framework checkpoint loads, twelve
PyTorch F32 cached-head contexts and twelve independent F64 cached-head contexts
are added. CPU, wall and address-space limits are fixed in PROTOCOL.json.
Every completed result and failure is retained. Incomplete prefixes have
unknown actual cost within their previously charged bounds; they are not
reported as zero or refunded.

There are zero new optimizer steps and zero encoder forwards. The study does
not run the entire learned encoder, qualify HIP, invoke a complete MCP model
transaction, or establish performance on new data. Public output consists of
aggregate JSON and hashes. Checkpoints, arrays, logits and executables are not
uploaded.

## Validation status

The fixed-parent Rust writer passed seven binary-format controls in run
46278365006 (source a730f84817542432aef5558cb7019b68a1fa5d90), with check,
Clippy, release tests and unchanged formatter output. The independent source
review found no blocking issue within the fixed-parent, offline scope.
Two initial source-control setup failures are retained. Neither used real
checkpoints, model forwards, gradients or training.

Actual full-checkpoint and framework qualification has not yet run.
