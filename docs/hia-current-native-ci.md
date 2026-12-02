# Explicit current Runtime and native distribution acceptance

This lane binds one actual Runtime commit R to an explicit Hepta source F and
its sole-parent derived commit D. It runs the original Runtime native gates,
then a fresh current native distribution and installation, the complete
fourteen-route compatibility consumer, and the installed sixteen-route Worker
and public job lifecycle consumer on one execution host.

The lane is an additional qualification profile. It does not alter the old
`hia-common-native-integration.yml` ninety-minute job, its historical F/D
assertions, or the original native workflow. A source-derivation PASS admits
inputs; it does not establish a cold, installation, Worker or whole-release
PASS. Every recorded result identifies the actual source and scope that ran.

## Selection and physical source admission

`.github/hia-current-native-source-tuple.json` selects the reviewed F, D, their
Git trees and all thirteen derived bootstrap/frontend files. Each file has its
complete byte count, SHA-256, Git blob and Git mode. A checked-in `event-head`
marker resolves once to the full forty-character commit of the triggering
workflow. This avoids a self-referential commit field while ensuring the
workflow and Runtime product use the same actual R. A manual dispatch supplies
all three exact commits and must match that resolved tuple; it cannot select a
branch, a historical fallback or another product.

The initial selected tuple is:

| Role | Commit | Tree |
| --- | --- | --- |
| Hepta source F | `9fd1e4f3a65e55572d0233d8dde0b9f4f88c41ec` | `2ac63db3dd1e79317df090b72b65c8d5df384f01` |
| Derived D, whose sole parent is F | `429f2309a9a24297787592f07260d164e62bf0b0` | `7cdc20a6ca9bde3cdad80f514f4b02dbe4d598a1` |
| Runtime R | The actual event commit, also recorded in every source receipt | The actual complete Git tree read at admission |

The reader verifies every tracked Runtime and Hepta D source file through a
held descriptor, with no symbolic links, a single regular-file link, complete
SHA-256/Git-blob readback and exact mode. It rechecks the held leaf and every
parent path after the read. A Git `assume-unchanged` marker cannot hide different
physical source bytes. D may modify or add only the thirteen explicit delivery
paths and must refresh both source-bound manifests. Unchanged original roots
need not be rewritten to manufacture a thirteen-file Git delta.

The Runtime and current Hepta catalogs are separately read in their own source
trees and must match the reviewed complete 233,965-byte SHA-256
`bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26`.
Equal catalog bytes do not expand the fourteen-route compatibility service or
claim that the general Runtime handlers have all been replaced. The default
sixteen-route selection remains its own explicit installed profile.

`HOLD_MISSING_DERIVED_DISTRIBUTION`, a mixed source tree, changed delivery byte,
foreign Git delta or catalog mismatch fails admission. No prior successful run
is substituted. The same complete admission is performed on the execution
host and repeated after the installed consumers finish.

## Original Runtime gate wrapper

`hia-current-native-original-runtime.yml` is a `workflow_call` wrapper around
the entire original jobs body. Exactly forty-one Runtime source expressions
are replaced with the admitted input. Reversing those substitutions must
recover the complete original jobs bytes and SHA-256
`06f955134e7253fc89eb4b20f5b5b1c73bc572b9cb9e76173f961f7bbae9187b`.
The unchanged nested original shard workflow is also admitted by its complete
Git blob. A timeout, assertion, command or nested workflow change is refused.

| Original scope | Preserved bound or complete set |
| --- | --- |
| Prepare, including checkout, source reads and retention | 900 seconds |
| Native partitions | All eleven, each with its original 900 seconds |
| Complete native collection | 900 seconds |
| Original Rust groups | All eight groups and all original recipes |
| Final strong aggregate reader | Original 60-minute job and original checks |
| Historical Runtime compiler | `d3e2c90173cf733e42b299d0c4274df4b593a12f`, explicitly separate from F/D |

This original compiler relationship is retained as an independent scope. The
subsequent current F/D installation runs its own fresh cold and does not inherit
the older compiler's result. Successful reusable-workflow outputs identify this
same run and attempt, including prepared-source, toolchain and complete-native
pins. The new wrapper does not claim it independently reread the original large
archive merely because it received those successful dependency outputs.

All concurrency groups contain the run and attempt identity and have
`cancel-in-progress: false`. They cannot cancel the historical workflow or one
another. The original historical workflow's own policy remains unchanged.

## Real operator configuration control

Both installed acceptance constructors formerly combined `execution_mode:
operator` with a nonempty `allowed_cwd_prefixes`. The production Runtime
validator rejects that combination. The candidate changes only those two lists
to `[]`; the original read/write path lists, flags, private directories, Worker
timeout and actual Runtime validator are preserved.

Before native execution, the workflow builds the actual selected Runtime with
Rust 1.95.0 and the locked all-features target, retains the build log and makes a
complete byte-equal single-link private image snapshot. The configuration gate
extracts the two actual constructor expressions from the selected source. For
each constructor it runs one positive and one original-invalid negative case
through that real Runtime image. The positive case must initialize MCP, return
the actual `effective_config` capability body with the original read/write
authority, and exit with complete stdout/stderr. The negative case must retain
the original operator sandboxing refusal. Sending, receiving, EOF, exit and
final configuration/stream readback share one absolute fifteen-second bound.

Only the pre-install unbound Worker placeholder is omitted in this narrow host
policy control. That omission is recorded explicitly. This control cannot
qualify a Worker or installation; the following original consumers require the
real native installation, full bindings and actual Worker execution.

## One host, one SSH owner, both installed consumers

The current execution wrapper uses the original `DisposableSSH` class from R.
It owns one temporary localhost SSH daemon, agent and host-key entry through
both consumer processes, then performs the original cleanup. Disposable setup
is restricted to a non-root GitHub-hosted runner. Key material stays in a
separate private directory outside the retained execution archive. Setup logs,
command receipts and all consumer outputs are retained. No installed production
configuration is changed.

The first process invokes `hia_current_native_acceptance.py` with the explicit
`native-mode8-v1` profile and the actual D. It performs both original public
default/false native builds, native installation, installed-source rebuild,
complete native Worker binding, all eleven HIA tools plus three metadata routes,
original owner controls and exact restart replay. Its own original cold
180-second work plus 3-second cleanup and every native stage bound remain in
the source unchanged. Release work retains its original 1,800-second deadline.

The second process invokes `hia_current_native_jobs_v1.py` with the exact full
parent report SHA-256 on that same host and SSH owner. It admits the actual
default sixteen-route selection and separately preserved fourteen-route image,
the complete mode8 installation receipt, real Worker entry/capsule/launcher,
all original 114 launch behavior pairs and 79 cancellation controls. Five
explicit real Worker cases retain the input lease, original v11 job identity,
public cancellation distinction, durable termination proof, restart/same-key
replay and exact auxiliary-job accounting. The original 5/15/30/180-second
observer boundaries remain in that unchanged consumer.

The GitHub-hosted job has a separate 360-minute platform ceiling, as documented
in [GitHub Actions limits](https://docs.github.com/en/actions/reference/limits). The new
aggregate observer stops after 330 minutes so the original complete archive
owner can still retain a failure. This cap can produce HOLD before every
theoretical worst-case stage budget is consumed; it never extends a stage or
turns a late result into PASS. The final full source readback and SSH cleanup
must also complete before that aggregate deadline. Interrupt cleanup addresses
only the held child pidfd; descendant custody remains with the original native
owners and is never inferred merely from the wrapper's child exit.

The Python profile remains 3.14 with the original four package pins:
setuptools 78.1.1, wheel 0.46.3, z3-solver 4.15.4.0 and jsonschema 4.26.0.
The ordinary compiler, linker, trace observer and OpenSSH setup use the existing
qualification dependency commands; versions and installation outcomes are
retained.

## Failure and skipped-gate custody

Selection/refusal receipts, source controls, build output, actual configuration
controls and step outcomes are retained with `always()` steps. Once the current
consumer starts, its complete private output tree is handed to the existing
full Unix archive owner, retaining its original 120-second archive deadline and
independent complete reader. No file is removed from a failed consumer to make
the artifact smaller. Temporary SSH private keys are separate from that tree.

A final independent summary uses GitHub's
[attempt-specific jobs endpoint](https://docs.github.com/en/rest/actions/workflow-jobs#list-jobs-for-a-workflow-run-attempt)
and reads every page of the current workflow attempt's
job inventory and retains the complete pages, actual job IDs, failures,
cancellations, timeouts and skipped outcomes. A successful summary requires
source admission, the entire original Runtime wrapper and current installed
job all to succeed. A platform interruption that prevents a final archive or
summary from running remains incomplete evidence, not an inferred PASS.

The result is called `CURRENT_NATIVE_COMPONENT_CHAIN_PASS`. It is not a claim
of historical 1146 differential protocol qualification, whole-release
qualification, production activation, NDU value, verifier soundness or a
performance improvement. Those gates retain their own explicit sources,
receipts, inputs and outstanding results.
