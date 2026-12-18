# Separate v11 historical Rust reference selection

The current-reference author now explicitly selects Runtime
fe512d82019e6b93007c01875e2d7b145153068b / 73b11b4ec83b547f57def3f6fe5dae6ddea3f461.
Only that literal tuple changes in run_reference.py. The complete old source is recoverable
through REFERENCE_SOURCE_RELATION.json; every function AST and the original retained Rust
target remain byte-for-byte unchanged. The actual v11 hia/src/main.rs was independently read
from Git and is identical to the previously selected current comparison source. The complete
29-file table is still enforced at execution; 28 original pin records are unchanged.

The same 300-second fresh locked Rust build, three 60-second replays, 243 exact output rows,
two separate live compiler-reader processes, complete original producer buffers and final
source/inode checks remain mandatory. No Rust or native execution is claimed by this commit.

R4 ran 37 source/process controls without failures, errors, skips, expected failures or
unexpected successes. The already-running serial cohort remains at its exact original
qualification-author commit 9ebb8350e99f9d621f4b9ec91994ce8cd0e87b99; no in-flight source was
changed or retagged. Fresh actual serial and packing outcomes are required before this
reference can execute.
