# HIA 26-limb exact F32 projection: frozen source and finite qualification preparation

This commit contains new source and a fully frozen 56-case request, not a completed native qualification. The earlier 52-case scalar result is independent and is not replayed.

The new input carries exact signed N/D in 26 little-endian u64 limbs, with 0 <= N < 2^1617 and 0 < D <= 2^1075. It returns the intersection of a finite F32 numerical-rank domain with GE/GT/LE/LT. It does not choose a model parameter or assert model/NDU quality.

The generated 47,101-byte HIA text has 11 functions, 103 blocks and 504 typed operations. Text generation ran once; HIA assembly, machine emission, reference, fixture factory and target calls were all zero at this source freeze. Historical initial SOURCE_READY and the later SOURCE_TEXT_EMISSION retain their distinct timestamps and counters.

The research borrowed-byte ABI has three full exports and one externally called target, with six pointer/length u64 arguments and a full u64 wrapper/Core return. The proposed 56 cases preserve all input/output/workspace pages and compare every byte against an independent rank-bisection reference. All-input machine refinement, live-provider integration, production admission, checkpoint quality and NDU optimization remain unclaimed.

Preparation source/resource originals are retained in Library `libfile_fde3_f-14c3f6d1b444819193dc6a58a9b23499_8da960a3c0b48191a74898256d846263`, ZIP 774,629 bytes, SHA256 a0187085b977a3b7471fc753810336d335ac7e6c9ef7c0a160b2abf25efdd50b. The archive contains 148 members; the 99-file compiler closure is exact to Hepta a2bc7dd6d479ca667098b83bc4c9fcce87e92580. Host runtime binaries remain separately hash-bound installed files.

Execution is a separate root-admitted step: 1 assembly, 3 primitive checks, 2 emits, 1 shared link, 56 independent reference and 56 target calls; no direct scalar helper, old52, model, Actor, DP or training calls. Resource limits remain CPU45/46 seconds, worker alarm55, wall acceptance60, AS1GiB, per-file4MiB and complete execution evidence below8MiB. Source and finite-case evidence are not substitutes for live64ops acyclic refinement or full model capability.
