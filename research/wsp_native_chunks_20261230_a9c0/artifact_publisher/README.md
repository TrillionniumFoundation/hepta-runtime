# Standalone inactive F32 publisher qualification — portable R2

Client date: 2026-12-30. This entry uses explicit file/directory arguments and runs
the same 14 publisher cases as historical R1. It does not require pocket_core.py,
pocket_fit.py, pocket_optimizers.py, pocket_replay.py, or a private BASELINE.json.
The R2 result explicitly records caller_source_audit.performed=false. Historical
R1 and its separate caller-unchanged evidence remain unmodified.

## Repository layout and replay

Place weight_artifact.py at the native research root, next to native_f32_chunks.py,
native_chunks.py, runtime_identity.py and RUNTIME_DEPENDENCIES.v2.json. Place this
README, regression_portable_r2.py and history/ under artifact_publisher/.
The two wrappers expect build_f32_v2/wsp_f32_replace_chunk_v1.so and
build_v1/wsp_f64_replace_chunk_v1.so below that same native research root.
Use the qualified compiler files identified by DEPENDENCY_GIT_SOURCE.json and
RUNTIME_DEPENDENCIES.v2.json already in the native research root.

From a fresh native research root, if the two ELF directories are absent, build:

```bash
export HEPTA_WSP_COMPILER_ROOT=/absolute/path/to/qualified/Hepta/language
python -B portable_build.py --compiler-root "$HEPTA_WSP_COMPILER_ROOT" --source-root . --output-root . --format both
```

The build refuses existing output subdirectories. Previously qualified matching
ELFs can be reused; do not delete prior evidence to rerun a build.
Run the independent publisher qualification from that native research root:

```bash
python -B artifact_publisher/regression_portable_r2.py \
  --publisher weight_artifact.py \
  --native . \
  --compiler "$HEPTA_WSP_COMPILER_ROOT" \
  --history artifact_publisher/history/weight_artifact_v1.py \
  --run artifact_publisher/run_local_001
```

The run directory must be new. All five paths are explicit and are resolved at
entry. The publisher is loaded from --publisher directly, and historical v1 is
loaded from --history with its exact source digest checked. Native and compiler
identities retain their existing qualification gates. Portability here means
path-configurable repository replay within the qualified native environment,
not cross-platform ABI compatibility or a complete environment closure.

## Recorded R2 execution

The recorded run used an isolated native research root containing no pocket caller
files or BASELINE.json. PRE_RUN_IDENTITY.json records that absence.
run_portable_r2/COMMAND.txt records the actual working directory and command;
stdout.log, PROTOCOL.json and RESULT.json preserve the original run.
PASS: 14 checks, 12 actual native calls (11 F32, 1 F64).
PUBLICATION_RESULT.json is an equivalent canonical serialization of RESULT.json.

The cases cover wrong F64 publication rejection, host/native F32 non-finiteness,
second-block old-word refusal, real two-block success, native empty-tensor receipt,
missing receipt coverage, post-link directory-fsync failure, post-link source
change, historical v1 post-link failure, stale source identity, oversized sparse
pre-read rejection, mutation during bounded reading, the MAX+1 growth cap, and
nonregular/symlink sources. Two actual calls reproduce historical v1 defects.
All new candidates are isolated synthetic inactive fixtures.

The root publisher remains SHA-256
f7a49cebc7c8394f3ec237c8b49fb04eddc3a6fd678e84c161f3b88ac5b46cd3.
R2 performs no model fit, encoder change, GPU execution, production adoption,
caller-source audit or Git push. Source equality remains limited to recorded
check instants; this is not production CAS. Uncertain publication retains the
existing intent/pending/recovery semantics rather than implying non-publication.
