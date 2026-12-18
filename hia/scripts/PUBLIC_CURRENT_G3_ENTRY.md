# Current B3/G3 public build entry

The ordinary `public_nine_build.py` entry now forwards both original G3 lineage
directories to an explicitly selected `CurrentPublicCompiler`. Supplying only
one directory refuses before creating a compiler or output area. An invocation
without the G3 arguments retains the original v1 constructor call shape.

For a v2 member, the entry calls `admit_member` before accepting the actual
source and image. That operation checks the registered public manifest, the
complete original producer directory, the source identity, and the live compiler
custody. The entry retains the existing source bytes, image bytes, source commit,
capacity profile, and non-standalone checks. It records the actual producer route
and receipt references for each accepted current member.

The final build report rechecks the original bootstrap descriptor and records
the actual B3/G3 custody, source tree, and compiler mode. It never reads a v2
single-image compiler property or invents one compiler image hash. Existing v1
member checks and final compiler report fields retain their original behavior.

## Validation and remaining integration

`authoring/current_public_g3_entry/SOURCE_CONTROLS.json` and its complete stderr
record the strict 53-case source gate: 12 entry controls, the 15 existing v2
producer controls, and the 26 existing public entry controls. All 53 ran with no
failure, error, skip, expected failure, or unexpected success. These controls use
explicit fixtures; the native call count is zero.

The source base is `875e04f2cf04454a260342ce12d882adb188f370`. The report pins the
actual source bytes exercised by the gate. The full source-binding successor,
paired inner/outer audit admission, current helper and authority image profiles,
and native whole-public-graph build remain separate integration gates. Their
qualification is not granted by this change. Default production activation and
`whole_public_graph_current` remain false.
