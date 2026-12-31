# Reviewed HIA programs through connected fs-verity

This explicit hosted entry connects the existing CompletePipeline MCP producer and
HIA ELF linker to the root-installed connected-fsverity executor. It is limited to
the existing reviewed loop/call program and its three entries. The expected scalar
results are 37, 47 and 65 for inputs 0, 5 and 8.

The public HIA tools and the default 12-tool catalog are unchanged. The default
Worker parser is unchanged. This mode has no implicit selection through a public
tool argument, environment variable or Context.

## Evidence and authority

The original producer still calls hia_candidate, hia_verify and hia_emit through
the actual Runtime MCP. It retains the object-only receipt and uses the original
same-source HIA linker to produce each final ELF. The original reviewed consumer
compares the entire object and linked image with its fixed construction, and
records the original native reference execution. No host linker, appended Worker
envelope or synthesized substitute ELF is accepted.

Delivery admission consumes all 33 required original files, the exact cold compiler
and report, both normal source identities, the actual Runtime binary, and the
original producer/replay result. Its caller must retain the complete original
producer owner, source/tool fences and artifact transport. A green JSON field from
an unrelated source is not a substitute.

Admission authorizes no new native execution. A separate initial-user-namespace
administrator installs the exact final image bytes with the existing
connected-fsverity-v1 installer, then creates a root-owned operator configuration.
The operator configuration selects the exact source pair, binary, 13 source files,
installed manifest, interpreter, namespace, unprivileged account, three descriptors
and three distinct invocation keys. It is create-only and mode 0444 under protected
root-owned ancestors. A public tool request cannot grant this authority.

The original installation contract remains in [README.md](README.md): exact
root-owned image paths, fs-verity digest, read-only nosuid,nodev mount, enforcing
profile, fixed UID mapping, original seccomp and Worker unit checks. No
directory-wide execute permission is introduced.

## Actual route

Use the existing original producer, retaining its original workflow/owner budgets:

~~~sh
python -I -B tests/hia_complete_pipeline_mcp_integration.py \
  --runtime <actual-runtime-binary> --runtime-source <normal-runtime-source> \
  --expected-runtime-source <actual-runtime-commit> \
  --hepta <normal-Core-source> --expected-hepta-source <actual-Core-commit> \
  --cold-report <actual-current-source-cold-report> \
  --output <new-producer-output> --execute-reviewed-object \
  <the-original-explicit-environment-selection>
~~~

All source identities and pins below must come from the actual result. A plan with
a null identity or ready=false is preparation only.

1. As the unprivileged operator, run the new admit action with a pinned delivery
   plan. It reuses the original cold admission and complete reviewed object/linker
   validators; it creates only a delivery report.
2. In one explicitly authorized administrator session, use the existing installer
   to stage the exact three image paths from that report. Explicitly remount the
   dedicated filesystem read-only and install its manifest/profile. Preserve the
   original inactive-manager and package/tool baseline requirements.
3. Use authorize as initial-namespace root to create the operator configuration.
   It checks the delivered descriptors, full selected source bytes and the actual
   installed immutable inodes. Root does not impersonate unprivileged operator
   admission. The first start separately performs that original admission.
4. Run the finite actual execution/recovery integration as the fixed unprivileged
   operator. It invokes each fixed key once, checks the kernel EXEC stop, exact
   connected inode, full final HIA bytes, fs-verity digest, sealed reference,
   actual expected scalar exit and durable original process terminal. It then
   starts fresh CLI processes to recover each original key twice and verifies
   that all original job bytes, identities and job membership remain unchanged.

The interfaces are:

~~~sh
python -I -B deploy/worker-connected-verity/reviewed_program.py admit \
  --input <delivery-plan.json> --input-sha256 <actual-sha256> \
  --output <new-delivery-report.json>

sudo -n -- <pinned-python> -I -B \
  deploy/worker-connected-verity/reviewed_program.py authorize \
  --input <administrator-plan.json> --input-sha256 <actual-sha256> \
  --output /etc/hepta-worker-connected-verity/<deployment>/reviewed-program.json

<pinned-python> -I -B tests/hia_reviewed_program_integration.py \
  --operator /etc/hepta-worker-connected-verity/<deployment>/reviewed-program.json \
  --operator-sha256 <actual-sha256> --delivery <delivery-report.json> \
  --delivery-sha256 <actual-sha256> --output <new-consumer-output>
~~~

For a single operation or later observation:

~~~sh
<pinned-python> -I -B deploy/worker-connected-verity/reviewed_program.py start \
  --operator <root-owned-operator.json> --operator-sha256 <actual-sha256> \
  --program probe_zero

<pinned-python> -I -B deploy/worker-connected-verity/reviewed_program.py recover \
  --namespace <original-private-namespace> --owner <fixed-owner> \
  --key <original-key> --operator-sha256 <original-authority-sha256>
~~~

The delivery-plan fields are closed: ready, source_pair, runtime_binary, core_root,
runtime_root, producer_root, cold_report, compiler, originals, driver, import_cache.
Both identities contain exact commit and tree. Each of the 33 originals has an
exact path, byte count and SHA256. The import cache is a new private location.
The administrator plan contains only ready, operator and the exact delivery report
pin. The source_pins object is the host module's exact 13-file set, including the
new resource, host and CLI; programs selects each admitted descriptor without
rewriting it. The namespace contains exact path/owner/uid/gid; its parent must
already exist and the namespace is new for first execution.

## Recovery boundary and refusal

A create-only intent, full source snapshot and frozen operator bytes are fsynced
before original START. A lost acknowledgement leaves that reservation intact.
Calling start again with the same key observes original STATUS; it cannot submit
START again. Recovery opens only an existing namespace and uses its frozen source
and owner record. It does not reread the current installation to authorize a new
effect. Unknown, missing, changed-owner, changed-key, changed-authority and
changed-boot records cannot authorize a replacement process. Partially written
namespace records remain refusal evidence; they are not automatically removed.

The expected scalars are nonzero process exit codes. Original process STATUS
therefore remains failed with exit 37, 47 or 65. The separate finite integration
assesses that exact mathematical result; it never rewrites the process terminal
to succeeded. Complete empty streams, an original terminal witness and exact
same-key recovery are all required.

This is the hosted process owner's same-boot recovery contract. It is not the
legacy native Worker ledger's keeper/release protocol, cross-boot recovery,
arbitrary HIA program execution or full business Worker qualification.
Producer tool replay and execution-consumer recovery are recorded separately.
The earlier default sealed/memfd EACCES remains independently open. Passing this
explicit route cannot change that result.

## Bounds and controls

The existing native reference execution limit remains 5 seconds. Original launch
and observation limits remain 25 and 15 seconds, with 3-second cleanup. The new
consumer integration has one 600-second stage inside the existing 1500-second
Worker owner; it does not reset or extend the encompassing 5400-second VM lease.
Original producer/build/linker budgets and the original eight Worker lifecycle
cases remain separate required evidence.

Finite source controls:

~~~sh
python -I -B tests/test_hia_reviewed_program.py
~~~

These include synthetic wire fixtures, real sealed descriptor custody, actual
short direct-child owners, exact source projection, durable intent/refusal and
read-only original STATUS selection. They do not execute a HIA program or load
AppArmor. Actual kernel unknown-image, tamper and unknown-memfd refusal controls
still belong to the fresh VM qualification.
