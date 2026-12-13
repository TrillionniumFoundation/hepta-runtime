# a041 d022/c703 reference build originals

This evidence pack preserves the completed build and source-custody records for Runtime source `a041bfc413a735db8e38e99ad57c9e36a2567e47` (tree `cb154e95dc0b7a84f72f99ab9f23ec367d1ecd84`). It is the explicit `c703-native-v1` successor of the d022 controller-capable reference. Its source changes and qualifications are separate from the default Runtime branch and the 45ce reference.

## Recorded results

The original v2 build job `1a270fd1f67-10ced-14c42` completed successfully. The default contract's two feature configurations passed 61 and 60 selected tests; the explicit c703 contract's configurations passed 61 and 60. These are four runs of the selected original expression, not 242 distinct tests or the complete Runtime suite. The original selection, feature flags, test threads, retries and command budgets are retained in the complete logs and result.

The actual release ELF is **24,685,872 bytes**, SHA256 **7a80482bf6fe2dde9a26d76bbc2cde2e32467e6c1f88d6f602f4998f70848db9**. The earlier v1 job ended with an independently observed cgroup OOM and no completed test gate. Its original compilation log and a bounded journal projection remain included. The v2 kept the original 8 GiB limit and changed Cargo build parallelism from two to one.

The separate read-only custody job `1a27144cf63-10ced-14f49` verified all 5,323 repository source files against their Git blobs and modes before and after, the actual toolchain identities, Cargo.lock, local repository packages, and 319 Linux-resolved registry packages against their complete original .crate bytes. The registry set includes development dependencies and is not a claim that every package was compiled. These records establish the recorded input provenance; they do not prove compiler or machine-code correctness.

## Complete retained bytes

`PARTS.json` describes 52 strict base64 pieces. Decoding and joining them produces the exact **8,371,068-byte** archive with SHA256 **b800d990b8fabd1dec777a9986bd004c9c7179a9818700e45588bcf413b4e136**. The tar contains **27 original members / 35,076,607 bytes**, including the actual executable, all four complete selected-test logs, the release log, terminal records, full source and registry maps, and the original custody report. `ORIGINALS.json` binds every name, size, mode and SHA256 and explicitly lists byte-identical copies omitted from duplicate storage.

The archive was first fully verified at its original ROG location. After intermittent read transport failures, a byte-identical copy was made through an already configured, strict-host-key-checked SSH route to an independent AI395 directory. Every downloaded chunk and the assembled archive were checked again against the original digest. This is a read-only evidence transfer, not a new build, native execution, or qualification on AI395.

`python3 verify.py` reconstructs the archive in memory and verifies every member. Optional `--binary-output /new/path` creates a new file only after full verification; the verifier never executes it. `PUBLISHED_FILES.json` binds all public files except itself.

## Scope

The original `SUMMARY.final.json` is the build/custody snapshot: its `protocol_1146_run=false` records that neither included job ran that campaign. Any later protocol campaign, including the independently registered a041 reference, has its own original job and results and does not rewrite this snapshot. This pack does not claim the original beb253 binary was reproduced, the full Runtime suite passed, default Runtime native-controller integration closed, or a production installation was activated. Private complete system-journal machine/session metadata is not redistributed; its full hash and the relevant OOM facts are retained.
