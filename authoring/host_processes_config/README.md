# HIA `host_processes` configuration projection

This component applies the original configured-host lookup and process-list
permission policy to a private immutable snapshot from the existing installed
configuration owner. It introduces no public selector or configuration-owner
operation and performs no file, process or network I/O.

## Authority and original behavior

The call order comes from `src/mcp/runtime/operator.rs`:

1. Obtain the installed runtime configuration.
2. Resolve the exact configured host name using `RuntimeConfig::host`.
3. Require `ExecutionMode::Operator`.
4. Require `allow_execute`.

The SSH target is never an alternate lookup key. The first error is retained:

| Condition | Exact error |
| --- | --- |
| Runtime unavailable | `runtime tools are disabled; start with --runtime-config <file>` |
| Unknown configured name | `` unknown host `NAME`; call host_list for configured names `` |
| Isolated host | `` host `NAME` is isolated; operator authority must be configured by its administrator `` |
| Execute permission disabled | `operator process inspection is disabled` |

Unlike the existing health-check projection, this operation checks operator
mode and execution permission and includes the original requested name in the
unknown-host error. Read roots, write permission and PTY permission do not grant
process-list permission.

The caller must obtain the snapshot from the one installed owner through its
fixed internal operation 16. It must retain the original configuration lifetime
and locks and must not accept a snapshot from public tool arguments. Parsing a
well-formed snapshot alone does not establish its authority.

## Integration ABI

The existing owner query is exactly 24 bytes:
`HRCFGQ01`, operation `16`, payload length `0`, as three little-endian u64 words.
Its full successful response is:

| Offset | Value |
| --- | --- |
| 0 | `HRCFGM01` |
| 8 | Status 0 |
| 16 | Zero |
| 24 | Payload byte length |
| 32 | `HRCFGI01` |
| 40 | Snapshot kind 3 |
| 48 | Arena byte length |
| 56 | Complete `HRCFGA01` typed arena |

The projection input is one frame:

| Offset | Value |
| --- | --- |
| 0 | `HPCFQ001` |
| 8 | UTF-8 host-name byte length |
| 16 | Full owner response byte length |
| 24 | Zero |
| 32 | Host-name bytes, then the full owner response |

The native borrowed-buffer entry is the ordinary six-argument HIA ABI. Output
must initially have at least 32 bytes. Successful snapshots require 32 KiB
scratch workspace. Workspace is private scratch, not the installed owner's
workspace; the source snapshot remains unchanged.

The output retains the `HRCFGM01` header. Status 1 carries the original error
bytes at offset 32; well-formed upstream owner errors are passed through in full.
Success has the following payload:

| Offset | Value |
| --- | --- |
| 32 | `HPCFI001` |
| 40 | Platform: 0 Linux, 1 macOS |
| 48 | SSH target byte length |
| 56 | Exact configured target bytes |

Return is the full output length. `0xffffffff` rejects a malformed private
frame or arena. `0xfffffffe` reports an output borrow shorter than 32 bytes.
`0xffffffd0` reports growth through the existing 32-byte
`HGRWS002, kind, required_extent, 0` record: kind 1 workspace, kind 2 output,
kind 3 resource refusal. The gateway must preserve input/owner-response custody
while satisfying growth and must not repeat configuration installation.

This projection reports the configured platform. It does not implement the
Darwin process helper or authorize using the Linux helper on Darwin.

## Arena validation and source identity

`author.py` reuses the complete native `config_identity_rea` arena admission and
schema initialization. Nineteen read-buffer byte/length primitives are adapted
to a logical subview beginning at the snapshot inside the outer frame. The
authoring code proves that reversing those primitive substitutions restores the
entire original program exactly. The new entry validates the outer lengths
before invoking that validator. Admission policy, node types, map ordering,
UTF-8 checks, pointer bounds and traversal limits are retained.

The output source is schema v9 HIA with 41 functions, 317 blocks and 3,531
operations. Qualified source SHA-256:
`3848286b636cc08dfffafb12ed907a83951daf57305e7a4103a003ebfede4e16`.
Qualified native image SHA-256:
`4fcb2e1b5b16b38af3da0354130f48ad010ad443b8e1ece4183895dad7ea9f5a`.
Composition metadata pins the installed owner, native schema, typed producer,
identity validator, original Rust sources, authoring support and UTF-8 helper.
Directly pinned Python modules execute the captured source bytes, avoiding
stale bytecode-cache substitution. Build inputs are rechecked after compilation.

## Actual qualification

The current admitted D6056/B3 compiler built the projection and unchanged
native typed producer/identity controls. Durable author/build job
`1a241d074fa-e37d-a74d` and qualification job `1a241d48293-e37d-a7a5` both exited 0.

`prepare_oracle.py` preserves the original Rust `HostConfig` types,
`RuntimeConfig::host`, `runtime_config`, `operator_host`, and the process-list
permission prelude. The standalone oracle uses a fixture installed-config
container and does not rerun original whole-runtime startup validation. Its
Cargo dependencies are pinned and built offline with `--locked`. The source
fragments and executable identities are retained with the observations.

The actual native controls passed:

- 68 original Rust lookup/permission outputs, including exact-name/SSH-alias
  collisions, both execution modes, both execute-permission values, both
  platforms, defaults, disabled runtime, long names/targets and error order.
- 27 output/workspace capacity cases.
- 17 malformed outer, upstream and identity frames.
- 26 malformed typed arenas, all refused by both the projection and the
  unchanged native identity validator, including corruption outside the chosen
  host and cyclic links.
- Input and output/workspace guard checks on every native call.

The typed-state fixture deliberately also covers states that original startup
validation would refuse. Those cases check the projection's original policy
semantics and hostile private-input handling; they are not installed-config
lifecycle evidence. Complete original fixture inputs and observed outputs are
preserved in `qualification/original-observations.jsonl.gz`.

## Explicit upstream schema blocker

Current Rust `HostConfig` understands `native_jobs`. The existing native
`scripts/config_schema.py` and typed producer do not represent it. The actual
control demonstrates that adding a complete valid native-job bundle produces
the identical native arena to omitting it, while current Rust accepts the typed
bundle. The snapshot therefore cannot prove whether the administrator supplied
this field.

Public integration must close this upstream schema gap or refuse such
configurations before the lossy parser. It must not silently drop `native_jobs`
and treat the resulting snapshot as a fully equivalent current configuration.
This component explicitly records `native_jobs_schema_supported=false` and
`public_registered=false`; a passing projection does not close that blocker.
The installed-owner lifecycle and public gateway remain separate qualification
steps.

## Reproduction

Run `author.py --runtime RUNTIME --hepta QUALIFIED_HEPTA --output FRESH_AUTHOR`.
Run `build.py` with the same admitted current compiler adapter, cold receipt,
and runtime tuple as the helper, passing `--original-runtime`, `--source`,
`--composition`, and a fresh output directory. The driver preserves the current
compiler's original admission gate and compiles the two native controls as
evidence-only modules.

Generate the bounded original oracle with `prepare_oracle.py`; its output
contains the pinned Cargo project. Build it with Rust 1.95.0 using
`cargo build --offline --locked` and an isolated target directory, retaining
before/after source hashes and the executable hash. Run
`tests/hia_native/host_processes_config.py --help` for the required native build,
composition, original oracle receipt, and helper-test loader paths. The
qualification scripts and Rust oracle are build/test tools, not execution
dependencies of the HIA service.
