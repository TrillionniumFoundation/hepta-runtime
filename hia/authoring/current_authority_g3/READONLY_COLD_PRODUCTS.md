# Complete cold product data inside the sealed read-only capsule

`readonly_cold_producers.py` is an offline data reader. It accepts only a
selection bound by the externally supplied `SOURCE.json` digest. It maps
original absolute identities through the fixed physical-origin index to real,
independent capsule copies; it never opens those original paths.

The captured Runtime functions `admit_current_manifest`, `project_manifest`,
`read_pinned_record`, and the entire `CompilerPair.admit_cold_inner` retain
their function ASTs. The latter still reads the actual 1 MiB output, source,
request, child stdout, parent receipt, image prefix and complete producer
directory. No unchanged A5 tail or full workspace retention is invented where
the original producer did not promise it.

Directory membership comes from the fixed live-admitted inventory. During a
semantic operation the reader first checks that domain, executes the original
relationships against the actual copied bytes, and checks the complete
inventory before success. This lets the original semantic invariant reject a
changed full output while preserving the final fixed seal and physical checks.

The live collector remains responsible for full cold and sixteen-stage G3
lineage admission before copying and at its final boundary. This module does
not stand in for that admission and grants no execution authority. Actual
serial and packing cohorts currently use cold-B3 products; an attempted G3
product is explicitly rejected by this offline reader.

The first combined source gate ran 56 tests: 38 existing capsule/boundary
controls and 18 new data fixtures, with no failures, errors, skips, expected
failures or unexpected successes. A complete original eleven-probe read-only
guard also ran around the synthetic cold fixture with equal before/after
snapshots. These controls execute no HIA or Rust target and do not claim the
full actual authority capture or its original sixteen mutations has passed.
