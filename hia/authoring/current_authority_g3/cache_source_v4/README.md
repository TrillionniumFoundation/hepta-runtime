# Cache constructor source successor v4

The current context is now checked as the first constructor action, before path resolution, any source read or directory creation. The owner must match the same cache state. The 38 strict source controls include two new closed-context and cross-thread constructor cases; both assert no Path operation and no directory write.

The complete per-build entry/exit scans, original physical-reader AST inverses, actual producer/copy reads and first compile guard remain unchanged. The original four native tests and their 120/20/30-second budgets remain unchanged. These source controls make zero native calls. The ongoing v3 R2 and all prior observations retain their original source scope; a new v4 native run remains required.
