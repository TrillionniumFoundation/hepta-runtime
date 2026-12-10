# Exact current-owner transport admission

The Runtime candidate at `73d66a1dfc2d38d0a865e1f40544bdaa9ab9f5c1` stopped
before native construction because its admission reader did not recognize the
current owner delivery. This repair admits one explicitly reviewed source and
distribution pair for **transport, source and byte custody only**.

It does not establish that this reader observed the original eight native owner
construction calls. It grants no fresh cold, native release, language, MCP,
installed Worker or production qualification. All of those gates remain required.

## Fixed inputs and original failure

| Input | Commit | Tree |
| --- | --- | --- |
| Runtime baseline | `73d66a1dfc2d38d0a865e1f40544bdaa9ab9f5c1` | `80735d70ccf6729b449a769de3fad19449752779` |
| Hepta source F | `17cd3de53a8da933cbe3425a3e5e11c2469c747e` | `af2d4aac2771c2867d3b4ab1657e191ef795f538` |
| Hepta distribution D | `017242f1b0464149237165772a1d83fb01fbe3ca` | `d363c81b38d4b4ad4eb09f8cc648956382b67df1` |

The [original joint run 48163997179](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/48163997179)
failed job `147823805564` at bootstrap admission. Artifact `16234622431` is
12,760 bytes with SHA256
`d0768b6c3bedfa302e2fcd661390cbe01dea02ac82eb68b6064b4a3fc287a790`.
The original ZIP was read completely and all 18 member CRCs were verified.
Its admission report is HOLD; all following native build, cold, release,
language and MCP steps were skipped.

The nine-field dispatch rejected D's additional
`current_owner_root_derivation` field and entered the old added-directory
profile. It then reported `bootstrap distribution changed files outside its
sole added directory`. D is actually F's sole direct child and changes only
the bootstrap and frontend manifests within the existing thirteen delivery
paths. Removing the new field would not repair the underlying incompatibility:
the current pair also lacked its complete cold-plan registration and the new
owner differs from the old historical owner image.

The current `main` tree at `4cecfc3a5d3e1ab227b663751a3057ee30cdd10a` contains
neither admission reader. This repair is based on the failed native candidate,
not a claim that this candidate has already become main.

## Admission checks

The existing historical and source-derived profiles retain their boundaries.
The additional `reviewed-current-owner-transport-v1` profile requires the whole
F/D commit-and-tree tuple, the exact ten-field bootstrap record, and the exact
owner derivation field domain. A missing, partial, mixed or unrecognized tuple
cannot select the owner exception or fall back to an accepted historical image.

The new profile independently binds the complete physical source contract,
native authority, owner helper, author, syscall capsule source, preseed/exporter
sources and both HIA sources to their reviewed sizes, SHA256 values and Git
blobs. The unchanged admission still reads the entire native source closure,
checks both Git trees, allows only the thirteen delivery paths to differ,
and validates the manifests, all ten ELF files and the frontend role table.

The full owner image is fixed at 171,178 bytes / SHA256
`73760d10a5084b3cf4b87385ef3f9432c9f15fa96caab699134b484ca710bcb3`.
The reader checks its complete 170,444-byte policy and 734-byte normalized
capsule. It independently reconstructs the two ELF length fields at offsets
96 and 104 and the policy displacement at offset 426, then compares the entire
image. Rewriting both delivery manifests cannot authorize another owner.

Only after this owner check succeeds may the current owner replace the
historical owner's product in this exact transport profile. The five other
unchanged initial roots still require their historical complete byte pins;
the existing derived-driver check remains active. The original seven-root
inventory, eight staged executable authorities and ten checked ELF files do
not change. No frontend executor is added to staging.

The full native cold sub-contract has canonical SHA256
`3c8538de5c92387da3151c91e8adaeb1df30d0104672f5baccba377a5635696b`.
It keeps all 14 checks, 60 phases, 479,890 nodes, the original scheduler, and
the original 180-second work plus 3-second cleanup limits. This is an exact
contract binding; changing the default historical node count is not part of
the repair.

## Evidence boundary

The original construction paths in the manifest are references. This reader
does not open them, execute the source authors or execute the native products.
The manifest's `native_stdout_selected` and comparison booleans are checked as
strict declaration fields; they are not promoted into observed execution.

The returned owner record explicitly states:

```json
{
  "static_source_and_image_bound": true,
  "capsule_image_reconstruction_equal": true,
  "native_invocations_read": false,
  "native_derivation_observed": false,
  "source_generation_observed": false,
  "historical_owner_image_read": false,
  "native_packer_image_read": false,
  "construction_reference_files_read": false
}
```

Global `fresh_native_cold_qualified` and `whole_native_qualified` remain false.
`hia_native_execution_chain.py` and the execution observer are unchanged: the
subsequent actual prebuild must pass its observer/construction checks and
match every one of the seven roots plus entry against the admitted output
pins. Original construction reports cannot substitute for that fresh gate.

## Actual local validation

The same unmodified F/D inputs were materialized in isolated directories.
F contained all 1,911 native source files, all importable Python sources,
and the declared delivery/history records: 5,999 selected physical files.
D contained its importable Python sources and delivery/history records:
4,088 selected physical files. Other tracked paths remained sparse. Git object
alternates were used; this is not an independent full-repository materialization
or a claim that every historical Git object was locally available.

`input-inventory.json.xz` preserves every selected input's path, complete byte
count, SHA256, Git blob and Git mode. A separate complete physical read checked
all 5,999 F files (408,159,375 bytes) and 4,088 D files (60,820,550 bytes) against
their actual immutable Git entries. `input-inventory-summary.json` binds both
the compressed carrier and its complete decompressed bytes. The temporary
physical copies may be removed after capture; the Git objects and evidence are
retained. This inventory does not extend the claim to the other sparse paths.

| Check | Observed result |
| --- | --- |
| Exact original reader, real unchanged F/D | Original HOLD reproduced, 4.132264 seconds |
| Repaired reader, same real F/D | `BOOTSTRAP_DISTRIBUTION_ADMITTED`, 4.266020 seconds |
| Complete native source closure read | 1,911 files / 347,338,825 bytes |
| Existing relevant reader controls plus new controls | 80 passed, zero skips, 15.567 seconds |
| New current-owner controls alone | 13 passed, zero skips |
| Workflow wiring | Two additional controls; original commands and budgets unchanged |

Validation used CPython 3.12.16 in a shared, non-exclusive environment. The
elapsed times are diagnostic wall times, not a performance comparison. No
native compiler, owner or workload image was executed in this validation.

The 13 new tests use real temporary Git repositories and physical reads of
explicitly non-executing synthetic files. They cover current-profile admission
and staged readback, old-owner preservation, exact tuple rejection, source/Git
drift, missing/extra fields, boolean/integer confusion, altered image/policy/
capsule bytes, all three restored layout fields, other-root preservation and
the complete cold contract. The published-tuple positive control now expects
the current owner pair; existing negative control bodies remain unchanged.
The joint workflow explicitly runs both the registry and owner controls before
admission. Neither command depends on test discovery.

The reports and complete relevant test logs are retained next to this document.
`workflow-controls.json` records a shell syntax check and byte comparison showing
that removing the two added command lines yields the original workflow exactly.

That byte comparison describes the original reader repair. A subsequent CI-only
follow-up pins this workflow's Python to `3.14.10`, a version accepted by the
selected native source profile. The floating `3.14` request may otherwise resolve
to an unsupported patch as the Actions manifest or runner cache changes. This
follow-up preserves the original evidence, reader bytes, source-control commands,
native execution gates, scheduler and qualification budgets; the earlier workflow
byte comparison is not a claim about the later pinned workflow.

## Reproduce the data-only read

From this Runtime checkout, use exact, clean F and D checkouts containing the
complete native source closure, importable Python inventory and delivery files:

```sh
python3 -I -B docs/evidence/hia-current-owner-transport-20261209/read_admission.py \
  --hepta /absolute/path/to/F --distribution /absolute/path/to/D \
  --report /absolute/path/to/fresh-report.json
python3 -I -B tests/test_hia_current_cold_plan_registry.py -v
python3 -I -B tests/test_hia_current_owner_transport.py -v
```

The replay script invokes the real `admit_distribution` function without
staging a second source copy. It records the reader source hashes and refuses
to overwrite an earlier report. For the original failure, provide
`--reader-directory` pointing to the three reader files captured from the exact
Runtime baseline above. Do not reuse a successor's result as an original result.

The remaining qualification is a fresh run of the original joint pipeline on
the published repaired Runtime head. Queued, skipped, cancelled or failed gates
leave that qualification open.
