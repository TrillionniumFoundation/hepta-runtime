# Fixed complete-source scanner comparison

This is an explicitly registered source-only experiment, not a materialization
receipt, native qualification or replacement of the original fifteen-minute gate.
The selected input is the exact Runtime commit
`0a7727ea05da105dc13269b87c437d8f38c682f3`, tree
`73517c4b4313dad8d7eece4bd9d3463026717e01`. The original ten selected directories
and five root-file names contain 25,418 files and 1,040,665,635 bytes.

The fixed order is original, fresh, fresh, original. Every invocation reads every
selected file completely and computes SHA-256 plus the Git blob hash. All four
complete name/byte/hash/mode results must equal an independently captured original
snapshot. The complete original reader is then run once more and the exact Git
commit/tree is re-read. Source loaders compile the captured full pinned bytes;
valid timestamp bytecode cannot stand in for those bytes. The original inode
reader and its original functions are not edited or monkeypatched.

The new scanner adds directory-relative no-follow reads and final path reopening
to the same result domain. Every scan is fresh; there is no digest cache. The
additional physical observation detects same-byte replacement, write-and-restore,
directory additions/removals and redirects. It is an ordinary-filesystem
observation, not an atomic lock. Its public evidence records the exact boundary
and explicitly excludes any claim of a general concurrent malicious-host proof.

Wall and process-CPU intervals cover only each complete snapshot invocation.
Input admission, result serialization, implementation readback and final source
verification are outside those sample intervals and remain in the overall owned
experiment. This comparison does not estimate total materialization speed by
multiplying a single result by the number of source projections.

The original `profile_hia_original_materialize.py` full-byte loader and original
preparation process owner are retained. The new hosted job keeps the original
fifteen-minute ceiling; its independent child retains the prior diagnostic's
stricter 840-second ceiling and original three-second owner cleanup. Complete
sample inventories, ownership and output are retained, including failures.

Before this full-input experiment, the independent fresh scanner passed 37 finite
real-filesystem controls. An earlier socket fixture failed with local EPERM before
the scanner was invoked; that original result is retained and no socket claim is
made. Four additional captured-loader controls passed locally: valid timestamp
bytecode is ignored, changed complete source is refused before its effect,
unexpected mode/symlink is refused, and terminal same-byte replacement is refused.
These finite tests do not predict the complete input experiment's outcome.

The previous actual original materializer profile ran in workflow 47361699854 /
job 145140661974. Its exact artifact is 15854438399, 4,470,197 bytes, SHA-256
`875316ecfa8bc4f114ae5333d0c55a6c960c2552dbaa20f938872d2a590c968a`.
The cProfile interval was 401.265060987 seconds, including 328.355652706 seconds
waiting for subprocesses. It does not profile the Python functions inside those
children. The five outer inode snapshots occupied 59.815606597 cumulative seconds
under instrumentation. Those are observed bounds on one scope, not uninstrumented
performance or a native gate pass.
