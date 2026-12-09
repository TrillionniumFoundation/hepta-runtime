# Current native cold evidence admission

`deploy/hia_native_cold_v2.py` admits the physical evidence from Hepta's native
`hepta.hia.selfhost-cold-replay.v2` campaign. The historical v1 integration
reader and its fixtures remain unchanged. This command does not run the cold
campaign, install a Worker, activate a service, or qualify another source tree.

## Inputs and trust

The caller supplies three independent expected SHA-256 identities: the complete
source profile, the original toolchain manifest, and the original cold observer
report. Select these from the reviewed source and actual retained build/run
records. Taking a digest from an arbitrary supplied report without checking its
origin does not establish that the reported execution happened.

The source profile is generated from an exact Git commit, with replacement
objects disabled. It pins the native support contract, complete authority list,
Agent catalog and published bootstrap manifest. The support contract then binds
every native source file. Worktree cleanliness flags cannot substitute different
source bytes into this identity. A profile has `cold_qualification_claimed:
false`; generating it is only an identity operation.

The reader retains the complete, byte-pinned Hepta native report admission
implementation and the original physical archive/journal decoder. It verifies
their full bytes before executing either Python reader. It also executes the
actual source-bound `hia-cold-report-admit` ELF through a sealed memfd, using the
original `HIACLD01` wire and its original 30-second admission timeout. A Python
metadata check cannot replace this native gate.

The original campaign budget remains 180 seconds, with three seconds for
cleanup. Both owner receipts must have the original complete binary shape,
success/cleanup fields and actual deadline relationships. No increased timeout,
partial archive, missing phase, unknown journal operation or Boolean/integer
substitution is admitted.

## Complete physical bindings

The reader checks:

- Every source file, the exact cold export inventory, the source and toolchain
  manifests, all toolchain images and the eight published bootstrap roots.
- The native build receipt and the complete descriptor derived from the
  source-bound current recipe. Historical recipes remain in the source tree;
  selecting one with a different root topology is rejected.
- The actual B0/B1/B2/B3 and M1/M2/M3 images, the observer image, all 60 ordered
  phase plans, all 19 qualification families and every original metadata check.
- All archive members and their complete SHA-256 values, with an exact match to
  each retained phase directory. Trailing and partial archive bytes are refused.
- Every journal node's operation, identity, arguments and payload against the
  exact source plan. Every imported image/source byte string must match its
  descriptor root or the exact prior phase publication. All physical compressed
  frames are decoded, including frames not needed for imported-byte checks.

Input capture opens each path component without following symlinks. Each leaf
must be a current-user-owned ordinary file with one link and no group/world
write permission. Captured descriptor and path identities are checked again
during and after admission. This guards the readback operation; it is not
remote attestation of the host, kernel, hashing implementation or hardware.

The output explicitly leaves `all_result_payload_semantics_reproved`,
`native_cold_execution_repeated`, `whole_worker_native_qualified`,
`whole_native_delivery_qualified` and `production_activated` false. Reading and
binding all recorded inputs does not independently reprove every native result
or execute every cold test again.

## Commands

Freeze the exact selected public source object into a new profile:

```sh
python -B deploy/hia_native_cold_v2.py freeze-source \
  --repo /path/to/Hepta --commit FULL_REVIEWED_COMMIT \
  --output /new/evidence/source-profile.json
```

Read an existing native campaign using the independently retained expected pins:

```sh
python -B deploy/hia_native_cold_v2.py admit \
  --source /path/to/exact-native-source \
  --cold /path/to/original-cold-output \
  --toolchain /path/to/original-toolchain \
  --bootstrap /path/to/original-bootstrap \
  --source-profile /new/evidence/source-profile.json \
  --expected-source-profile-sha256 EXPECTED_PROFILE_SHA256 \
  --expected-toolchain-manifest-sha256 EXPECTED_TOOLCHAIN_SHA256 \
  --expected-cold-report-sha256 EXPECTED_OBSERVER_REPORT_SHA256 \
  --output /new/evidence/admission.json
```

All output files are create-only. `source_profile_file` identifies the exact
profile file bytes; `source_profile_value_sha256` separately identifies its
canonical JSON value. These are deliberately distinct identities.

The offline suite uses non-executing fixtures and does not claim native
qualification:

```sh
python -B -W error::ResourceWarning tests/hia_native_cold_v2_tests.py -v
```

`tests/hia_native_cold_v2_fixture_controls.py` takes the same input and expected
pin arguments, with `--output` naming a new directory outside all original
trees. It first runs complete physical admission, then executes the original
native final gate on mutated copies and checks missing/changed physical inputs.
The original campaign remains untouched. Each actual native rejection must be
an observed terminal input refusal, not a timeout or an unrelated process
failure. Partial progress is retained if any control fails.

## Worker and Runtime qualification

The next joint gate must use a source-matching installed `hia-agent-worker`, its
full profile, capsule and native launcher. The existing Runtime configuration
key `python_executable` is a compatibility key: Hepta's installed native entry
accepts the existing `-B -E -s -m hepta.hia_agent_worker` argv prefix and hands the
request to its sealed native launcher. Choosing this entry does not require a
new arbitrary-command MCP tool.

A complete current gate must also retain the original eleven-tool scripted
loop, lease behavior through rollback and release, request/profile/installation
identity checks, restart replay without another job, wrong-pin UNKNOWN identity
through restart, and the original process terminal/output observations. The
historical identity-helper plus hosted Python Worker campaign cannot stand in
for those checks on the actual installed native Worker.

No current joint workflow is enabled by this reader alone. A historical baseline
readback qualifies only the identity and scope recorded in that readback.
