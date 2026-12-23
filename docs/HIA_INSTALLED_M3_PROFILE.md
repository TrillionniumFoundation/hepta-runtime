# Installed portable M3 native Core profile

The explicit Runtime profile is
`installed-module-m3-native-core-object-v1`.
It is a separate installed, object-only selection. Adding the enum, preparing
its files, passing source controls, or qualifying one of the four repository
development profiles does not qualify this installed profile.

The selected source pair for this profile is Hepta
`823b0f321f96c0184660c089de4192302cf7736c`, tree
`15b2f8e311382d257421e27857c2705eb8f012d2`.
The tracked Runtime source-pair configuration and package helper must name the
same source before the new gate can run. Source identities select inputs; they
do not transfer another commit's runtime qualification.

The retained source M0/M3/Core manifests use the original GNU compiler target
`x86_64-unknown-linux-gnu`. The separately installed portable manifest and its
four-helper bundle keep the ABI target `linux-x86_64-lp64`. These are distinct
fields with independent exact checks; neither target spelling is an alias for
the other. Source-only preparation and metadata observations do not qualify the
installed Worker, and the interrupted 32-control observation remains unknown.

## Operator selection and discovery

The same ordinary HIA tool catalog is used. The public caller cannot select
this profile or supply a compiler/helper path in a tool request. An operator
selects the installed Worker launcher and supplies all of these existing
configuration fields together:

| Configuration field | Actual source of its value |
| --- | --- |
| `selfhost_module_profile` | `installed-module-m3-native-core-object-v1` |
| `selfhost_compiler_manifest` | The prepared `native/installed-m3-manifest.json` |
| `selfhost_compiler_sha256` | SHA-256 of those exact portable manifest bytes |
| `selfhost_module_native_helpers_sha256` | SHA-256 of the prepared internal four-helper bundle |
| `worker_sha256`, `backend_sha256`, `catalog_sha256` | The actual installed launcher's discovery result |

The profile uses the internal bundle. An external helper path/hash, an execution
producer, a shared-object producer, or a complete-pipeline producer cannot be
combined with it. The old four module profiles and the primitive installed
profile keep their own selection and qualification boundaries.

The installed entry loads only the installed `hepta` package and its declared
resources. It rejects repository `tools`, `tests`, and `experiments` imports,
preserves original stdin/stdout bytes, and rechecks the portable selection
before and after the Worker. Discovery contains both
`installed_m3_native_core` and the compatibility member
`native_core_installation`; they identify the same new installed selection.
Neither is an old source-tree installation receipt.

Source formats, Core schemas, capacity limits, assembly ownership, helper
identities, and proof boundaries come from the selected package's actual
registry and discovery. The Runtime does not maintain a second handwritten
capacity table.

## Preparation is not qualification

The source-owned Hepta API is:

```python
from tools.prepare_hia_installed_m3_core import prepare

prepared = prepare(
    output,
    module_manifest=original_m3_core_manifest,
    module_manifest_sha256=original_m3_core_manifest_sha256,
    helper_manifests={
        "identity": original_identity_manifest,
        "assembly-core": original_assembly_frontend_manifest,
        "assembly-renderer": original_assembly_renderer_manifest,
    },
    compiler=original_cold_b3,
    cold_report=original_complete_cold_report,
    deadline=existing_absolute_monotonic_deadline,
)
```


The three scalar/assembly helpers remain bound to the actual cold B3 compiler.
The Core helper remains bound to the actual M3 modules compiler. The preparation
keeps their original records and bytes, and writes a new enclosing installation
manifest. It does not rewrite the original physical owner records to pretend
that copying restored their former inode or path custody.

`deploy/prepare_hia_installed_m3_compiler.py` joins that source-owned preparation
to the fresh installed wheel's complete module/resource inventory and derives
the Runtime entry binding. Missing members, additional members, links, mutable
copies, wrong package sources, or a changed complete source snapshot are refused.
The result is `PREPARED_NOT_QUALIFIED`, with installed MCP, target execution,
default selection, and production activation all false.

## Separate same-job gate

`.github/workflows/hia-installed-m3.yml` owns one independent job. It does not
replace an existing four-profile job or add its result to their qualification
union. Its sequence retains the original current source/cold, M0, 19-stage M3
lineage, controlled interruption and fresh recovery, native Core controls,
ordinary source Workers, and complete reference objects. It then builds the
same-job B3 helpers, creates a fresh wheel installation, and executes the new
installed profile.

The source reference objects are comparison inputs. Both actual installed
subjects must still independently import and verify their complete Core, emit
through their installed M3 compiler, and rederive the entire encoding. The
complete compiler subject preserves its 126 functions, 1,520 blocks, 8,057
operations, and original implicit scalar exports. No generated object is
invoked by this object-only gate.

The gate retains native v2 parsing with original source positions, the native
assembly renderer, object-only refusal controls, the original borrowed-resource
export refusal, public selection refusal, and wrong-pin UNKNOWN behavior.
Restart replay must reuse the original owner. Fresh-Worker replay must have a
different actual owner and the exact original Worker receipt. A replay is not
counted as new code generation, solver work, or native execution.

Every compiler invocation used for emission or encoding must expose the actual
pre-launch stdin, request, and custody artifacts. Their raw bytes are retained
before comparison with an independently calculated expected Core wire. The
capture's actual write length/hash and parent/child identities must match those
originals. The compiler's parent then joins exactly one original installed
Worker PID, raw process request, stdin, full streams, and durable terminal.
Derived bytes are never substituted for a missing original.

Each controller epoch is audited before switching ownership roots. This keeps
an old owner and a fresh owner with the same request key distinct. All existing
entry observations must be accounted for; partial, truncated, cancelled,
unconfirmed, or mismatched originals keep the result on HOLD.

| Limit | Bound retained by the independent profile |
| --- | --- |
| Job | 60 minutes, for this new job only |
| Private Python preparation | Original 120 seconds |
| Cold replay | Original 180 seconds plus 3 seconds cleanup |
| Original M0/M3/Core native stages | Their unchanged source-owned limits |
| Each B3 helper preparation supervisor | 60 seconds plus 3 seconds cleanup |
| Fresh wheel chain supervisor | Original 60 seconds plus 3 seconds cleanup |
| Portable preparation | One absolute 120-second deadline |
| Worker | 120 seconds, 1 GiB |
| MCP transport / response | 180 / 30 seconds |
| Per-context wall / native wall / memory | 600,000 ms / 10,000 ms / 512 MiB |

The helper preparation supervisors are explicit task-local outer owners; they
do not extend any inner native limit. Complete source snapshots, source-owned
admission, raw process records, stdout/stderr, per-stage outcomes, and all
failures are uploaded even when a later stage fails.

A full new PASS may produce `inactive-profile-candidate.json`. It omits host
authority and requires explicit host binding. Its availability is limited to
the same actual installed paths, exact Runtime binary, and completed new
qualification. It is not deployment, default activation, installed cold
rebuilding, full Worker self-hosting, universal machine refinement, or a proof
of the complete compiler's resource-carrying external ABI.

## Validation status

Source controls use synthetic records and inert fake packages. They can check
selection, copying, type distinctions, refusal behavior, origin retention, and
consumer joins; they do not establish an actual installed MCP PASS. Rust enum
and provider tests require the normal CI toolchain. The independent job must
produce and retain its own complete native and MCP originals before an
operator can rely on this profile's qualification.

