# Scalar-call execution through ordinary Runtime MCP

This is an additional, explicit qualification of
`scalar-call-loaded-execution-v1`. The driver is
`tests/hia_scalar_call_mcp_integration.py`. It does not replace the native-helper,
complete-source-pipeline, Runtime Rust, or Hepta formal gates.

## Product and source selection

The starting product is Runtime
`e4f87155d28e06759d2331fe0a597df30d4bfce2` paired with Hepta
`e271a4c6190bb50e8fc072303a56ba2090f61fbc`. This exact Hepta source includes
the scalar Core equivalence result contract, complete-source preflight and
complete discovery-resource observation. The finite loaded scalar profile
keeps its original execution domain. Historical 4fcb Worker originals and the
successful e615/0e494 MCP run retain their original source identities.
The driver and its controls must first
be committed in a reviewed descendant of that Runtime product. Running an
untracked copy beside an old checkout cannot qualify it.

The active driver selects the current exact Hepta source documented in
[source-pair qualification](HIA_SOURCE_PAIR_INTEGRATION.md). The starting
Runtime product above remains the required ancestry anchor; the historical
Hepta source is not substituted for the current source pin.

Both checkouts must be clean. The selected Runtime checkout must include Git
history through the starting product. A default depth-one Actions checkout is
insufficient; use `actions/checkout` with `fetch-depth: 0` for this lane, or
provision the needed ancestry before admission. The driver checks locally
present ancestry and never fetches source.

The operator supplies the actual reviewed Runtime executable and its complete
SHA256. The driver binds that executable, the selected exact Runtime source,
the selected exact Hepta source, and the original three Worker installation
identities. Both catalogs must have SHA256
`28673df88e8a1af7403b68c200f6c39df3f63bc9b3b491e349db07326395be2f`.
The current source-pair manifest and the tracked driver's `HEPTA_SOURCE`
select Hepta `1cbf51308a23bee8e87995770292db3081282dac`. The starting product
above remains the ancestry anchor; it is not the active source-pair pin.

An executable hash identifies bytes. The separate original build and Rust gate
records establish how the operator obtained them; this qualification does not
prove a compiler or derive a binary from a commit mathematically.

## What actually runs

Both genuine Hepta examples remain mandatory. A third, independent checked
release uses the repeated fixture and a changed candidate, as described below:


| Case | Original source | Workload values |
| --- | --- | --- |
| repeated | `examples/hia_safe_core/scalar_calls_repeated.core.hepta` | 0, 35, 4294967295 |
| depth4 | `examples/hia_safe_core/scalar_calls_depth4.core.hepta` | 0, 35, 255 |

The repeated case reverses its source function order, matching the original
Hepta Worker qualification. Each workload and future lease use that program's
actual `exports[0]`; no generic fixture function name is substituted. Expected
sample values come from the original verified Core interpreter and remain
separate from the all-input finite SMT claim.

The controller uses actual Rust stdio MCP and configured SSH process ownership.
It schema-validates all twelve HIA contracts. The ordinary Agent path uploads
the source, freezes a context, admits the candidate, proves Core admission,
emits a canonical shared ELF, obtains the explicit scalar-call proof, evaluates
baseline and candidate, and adopts the retained generation. Source artifacts
are uploaded before starting the context clock. Bulk measurements and query
readback occur after the context-bound operations.

The repeated case also imports a second, different canonical Core through the
same MCP session. Its only source change exchanges the `helper` operation's
`int.add.wrap` arguments from `["x", "one"]` to `["one", "x"]`. Both sides retain
the actual two-call u32 DAG. The driver requests `behavior_equivalence` with
the original candidate as the explicit `base_program`, a Core subject and the
ordinary discovered `validation` profile. The separate
`validation_scalar_calls` profile remains reserved for supplied-ELF machine
refinement. The actual returned method must be
`independent_scalar_call_core_equivalence`, not canonical identity.

This extra comparison shares the original context and its unreplenished clock.
Its upload, admission and proof have ordinary original Worker owners and join
both same-key and Runtime-restart replay. The original native build, evaluation,
adoption and lease still use the original repeated candidate. The comparison
therefore qualifies this Core proof path. Its own comparison record retains
`changed_Core_execution_or_adoption_qualified=false`; the original repeated
scene still executes and adopts its original candidate. The separate third
scene supplies the changed-candidate execution and adoption observations.

The operator selects `hia_worker.scalar_call_execution_profile`. The existing
Worker launcher remains `python -B -E -s -m hepta.hia_agent_worker`. Other
producer, helper, and Worker-release selections are absent. Even an empty
inherited `HEPTA_HIA_*_MANIFEST` is a refusal; the driver does not erase it.

The future-call API uses the fixed `--consumer` entry in the same tracked
driver. Each action is an actual ordinary Runtime `process_start` request
with a stable original key, exact command/stdin digest, configured limits,
and a complete confirmed terminal:

1. Acquire the adopted lease under its original owner.
2. Replay every original HIA mutation with the same body and key.
3. Stop and reopen the actual Runtime stdio process using the same private
   state/configuration; replay the mutations and confirm the same owners.
4. Replay the completed acquire owner, requiring `reused=true`,
   `retried_launch=false`, unchanged job inventory and identical complete output.
5. In a new consumer owner, reopen the store and invoke the retained lease
   with the actual export and argument 35.
6. Release the lease in another original owner.
7. In a final owner, require the original `E_HIA_LEASE` admission refusal
   for invoking that released lease.

The consumer uses the normal hosted service API inside the complete scalar
execution scope. It is not a native Worker release. The controller does not
instantiate a service for business calls. Consumer source, installation and
import inventory are checked before and after each action. The actual
supervisor-provided `HEPTA_RUNTIME_JOB_ID` must match its original owner.

A documented unsupported `output_kind=object` request also preserves its
actual `E_HIA_EXECUTION_PROFILE` refusal, original Worker owner and replay.

## Independent three-claim checked release

The additional scene discovers the issued `hia-checked-release-v1` objective
and freezes a new context with the original repeated workload and budgets.
It imports both the baseline and the argument-exchanged candidate and requires
different canonical Core identities. It independently obtains Core admission,
`behavior_equivalence` against that baseline, and `lowering_refinement` for the
candidate's actual object and final shared image.

Evaluation loads the two distinct native subjects with all three original
receipts. Six separate negative requests omit one required claim at a time
from `hia_evaluate` and `hia_adopt`; each must retain its exact
`E_HIA_CLAIM_REQUIRED` response and the missing claim. The complete three-receipt
request then adopts the proved candidate. All original successful and rejected
business requests participate in same-key and actual Runtime-restart replay.

The consumer binds the issued objective and context, both original Core files,
objects, final ELF files, immutable execution subjects, actual loading owners,
measurements, full cost ledger and adoption receipt. This third scene adds no
lease invocation; the two original scenes retain their existing future-call
owners and released-lease controls. Its complete result is required in addition
to those two original cases and the independent release-context discovery.

## Budgets remain unchanged

| Boundary | Existing limit |
| --- | --- |
| Context total wall time | 600000 ms |
| Evaluation aggregate native child wall time | 10000 ms |
| Each future lease invocation's native cap | 10000 ms |
| Core equivalence total checker wall time | at most 10000 ms, within remaining context time |
| Core equivalence original SMT text | three obligations, at most 2 MiB in total |
| Native child memory | 536870912 bytes |
| Original Runtime Worker/consumer supervisor | 120 seconds, 1073741824 bytes |
| MCP client request timeout | 180 seconds |
| Each owner wait observation | at most 30 seconds |
| HIA artifact page | at most 65536 bytes |
| Complete HIA artifact / per-case readback | 8 MiB / 64 MiB |
| Complete original owner stdout or stderr | 512 KiB per stream |

There is no CLI flag to enlarge a limit, skip a case, disable schema validation
or accept a partial stream. A slow or unknown run remains HOLD. A succeeded
owner without a fully read result still needs its original streams; success
alone does not recover an unknown RPC outcome.

## Original evidence and limits

Each case retains the actual source and canonical Core, context, workload,
objective, cost policy, diagnostics, complete object/final ELF, immutable
execution subject, original proof receipt/evidence/assumptions, evaluation and
adoption receipts, full cost ledger, and later lease receipt through `hia_read`.

The independent proof has five original supplied-object/ELF obligations.
Baseline, candidate and future lease require three distinct fresh execution
children. Each retains fifteen original queries: five before loading, five
with the before-call live observation, and five with the after-call observation.
Thus each case preserves 5 + 45 query occurrences and their identified solver
conclusions. The controller consumes these original facts without launching a
replacement solver or loader.

The repeated case additionally preserves the two actual canonical Core files,
the changed source and admission diagnostics, and the new proof receipt,
evidence and assumptions through complete MCP readback. This check's three
original queries are inline `smt2` strings in its evidence artifact, rather
than independent machine-query artifact references. The evidence bytes remain
intact; their exact UTF-8 query bytes are additionally saved under
`core-equivalence-queries/`, with original names, hashes and lengths:

| Original Core obligation | Required result |
| --- | --- |
| `well_typed_input_domain_nonempty` | sat |
| `both_call_closures_return_for_all_inputs` | unsat |
| `complete_exported_return_values_equal` | unsat |

`rebind_programs` and `consume` check the actual two programs, complete original
queries, identified checker and solver, original deadline, assumptions and
proof scope. The controller never calls `validate_equivalence` to reconstruct
the Worker result. The unchanged 100 machine/execution query occurrences across
both original cases and these three Core queries must all survive. Runtime replay reuses
the original process result; it does not claim a new Python checker execution.

The third checked-release scene separately retains three original Core
equivalence queries, five candidate machine-refinement queries, and fifteen
fresh execution queries from each of its two original loaded subjects:
3 + 5 + 30 query occurrences. Its two distinct native PIDs and aggregate native
wall cost must match the original receipts and unchanged native budget. The
six required-claim refusals and the final adoption are consumed from their
original responses and artifacts.

The unchanged Hepta checker consumers verify finite call inventory,
Core/object/ELF binding, complete executable RX observations, entry/caller ABI
observations, full-RAX results, unchanged before/after mapping and permissions,
and retained assumptions and unproved obligations. Each native child's complete
stdout and empty stderr must match its report byte for byte.

Every original mutating HIA request additionally retains complete actual Worker
stdout/stderr, request/profile/installation binding, durable owner and confirmed
terminal. Each original controller owner JSON is saved byte for byte and its
digest is checked before and after same-key and Runtime-restart replay. Consumer
records bind the exact process request digest, stdin,
source, installation and lease. Protocol, tool intents/responses and owner
reads remain in the evidence directory.

Old receipts grant no future loading authority. Two permission observations do
not prove continuous permission invariance. This does not prove arbitrary
loops, borrowed resources, recursion, the Python checker, the full hardware
ISA, all caller/loader behavior, whole-language safety or optimization gains.

## Prerequisites and command

Use the already approved Linux x86-64 Python 3.14 environment with the original
`z3-solver==4.15.4.0`, `jsonschema==4.26.0` and normal native prerequisites. Use
an actual Runtime executable built and checked under the repository's pinned
Rust/dev rules. A different old executable is not an alternative qualification.

The existing-dev route requires an existing canonical private workspace,
the current non-root user, already configured same-user loopback SSH,
the normal strict host-key policy and existing user systemd resource control.
It creates no credentials, SSH service, known-host entry or linger setting.
Missing configured SSH access is a prerequisite HOLD.

Example with operator-provided paths and the final reviewed Runtime commit:

~~~bash
/path/to/approved/python3.14 -I -B \
  /path/to/runtime-source/tests/hia_scalar_call_mcp_integration.py \
  --runtime /path/to/reviewed/hepta-runtime \
  --runtime-source /path/to/runtime-source \
  --expected-runtime-source FINAL_REVIEWED_RUNTIME_COMMIT \
  --expected-runtime-binary-sha256 ACTUAL_RUNTIME_BINARY_SHA256 \
  --hepta /path/to/exact-Hepta-1cbf513 \
  --expected-hepta-source 1cbf51308a23bee8e87995770292db3081282dac \
  --environment-profile existing-dev-ssh-v1 \
  --existing-dev-root /path/to/already-private-workspace \
  --existing-dev-ssh-target ssh://CURRENT_USER@127.0.0.1:EXISTING_PORT \
  --output /path/to/already-private-workspace/scalar-mcp-attempt1
~~~

A separately authorized real GitHub-hosted lane may use
`--environment-profile github-disposable-ssh-v1 --allow-disposable-sshd`,
its workflow-provided `RUNNER_TEMP` output and the actual `GITHUB_ACTIONS=true`,
`RUNNER_ENVIRONMENT=github-hosted` environment. Do not manufacture those
values on a dev host. This reuses the original disposable SSH helper and cleanup.

An explicit development run may instead select
`--environment-profile private-local-ssh-v1 --allow-private-local-sshd`
and `--private-local-root /path/to/already-private-workspace`, with its fresh
output beneath that workspace. Use these options in place of the
`existing-dev-*` options above. The driver loads the same tracked, exact-source
private-local SSH fixture as the other native MCP gates. It creates its own
same-user loopback service and task-local keys and host policy, uses the
configured private SSH file for both Worker and future-call owners, and checks
the complete policy and original user resource controls. Existing SSH inputs
remain unchanged; cleanup must confirm removal of the fixture's own resources.
The original existing-dev and GitHub environment profiles keep their own
prerequisites and cannot accept private-local flags.

The output and sibling `.private` directory must not exist. On a lost or
unknown observation, keep evidence and original private owner state.
Reconcile the recorded owner. Do not change a key or use a new attempt
directory as permission to repeat an uncertain effect.

`report.json` starts with `runtime_mcp_qualified=false`. Both original cases,
the independent checked-release context and the complete third execution scene
must succeed, including original-owner replay, Runtime restart, future
invocation, released-lease refusal, all six missing-claim refusals,
evidence/source checks and confirmed cleanup. Only that complete outcome can
produce `status=PASS` and `runtime_mcp_qualified=true`. The top-level
`changed_Core_execution_or_adoption_qualified` becomes true only after this
whole result and cleanup succeed; a partial third scene cannot promote it.
The report retains each earlier scene's original narrower scope. A driver
implementation or an in-process Hepta service run alone does not qualify the
actual Rust/SSH transport.

## Local controls

~~~bash
/path/to/approved/python3.14 -I -B \
  tests/test_hia_scalar_call_mcp_integration.py -v
~~~

These standard-library controls exercise request/owner/lease/terminal predicates,
both Core proof subject identities, original inline SMT byte retention/order,
exact durable owner bytes, raw Git source admission, missing ancestry and
unchanged limits, the separate private-local selection, and the exact six
three-claim omission records. They do not supply fake Workers or claim a
successful MCP business chain. They can run
before real SSH/stdio qualification and do not replace it.

