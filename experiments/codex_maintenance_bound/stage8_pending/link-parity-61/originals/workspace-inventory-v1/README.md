# Original complete workspace construction HOLD

Durable Desktop job 1a23e437bf1-e37d-6c45 ended failed/1 with complete durable output. The original Cargo nextest list command remained under its 1,800-second owned work bound; it reached that deadline at 1,800.000751910 seconds. Cleanup took 1.037265226 seconds, with zero remaining descendants. The outer observer took 1,873.733941916 seconds including all original source/fixture capture and final verification. No test inventory or test execution was produced.

The full original 51,156-byte stderr contains ordinary compilation through core, app-server, TUI, exec and cloud-tasks, without a compiler error. The actual cgroup retained 16 GiB and swap zero, reached its maximum with 38,833 memory.max events, and reported no OOM event or OOM kill. This is evidence of pressure, not a measured attribution of total runtime to memory reclaim. Source61 and all 86 formatter auxiliaries remained byte-identical.

The explicit next construction control reduces Cargo compile concurrency from eight to two. Test concurrency remains eight. Every original source, package, test, budget, memory ceiling and nextest override is retained. Existing ordinary Cargo cache and the entire failed attempt cost remain recorded; a later success cannot be called a cold build or erase this HOLD.
