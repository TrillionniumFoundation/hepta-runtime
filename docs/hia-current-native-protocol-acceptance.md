# Current native protocol with two real endpoint bundles

`tests/hia_current_native_protocol.py` runs the complete frozen 1146-case
protocol qualifier and its unchanged independent reader. It accepts two
explicit config/manifest pairs: one for the frozen Rust process and one for the
current installed native process. The entry never creates a controller
manifest, substitutes a catalog, edits an executable role, reduces the corpus,
normalizes an additional output difference, or increases a case deadline.

## Why the endpoint manifests are distinct

The frozen Rust oracle is source
`d022649c64b48fb2a43263faf90103a9a8957b94`, tree
`d1fde2b0f5855dc20e9a0e5791ac88aef97a759d`, executable SHA256
`beb253af13ab729bd8c25c96f2d4b80a2c931c905ad33559ef8997f4cabf43c7`.
Its unchanged `Release::load` compares its controller catalog with the full
embedded catalog bytes. That catalog's SHA256 is
`b6b8054ce46ae9ceac260e99a3d1beaf5d6c9343bc4c6e5d96281eedd3c3edfd`.

The current native catalog SHA256 is
`bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26`.
These two complete JSON documents differ only at `/transport/protocol`; the
entry checks their full bytes and independently compares the eleven tool
contracts. It reads the reference catalog directly from the frozen Git object
and the native catalog from the selected Hepta source. It does not rewrite
either selected catalog to make the other endpoint accept it.

Both supplied manifests must have the complete nineteen-role v26 inventory.
Every role is read as a stable ordinary file and checked against its manifest
SHA256. The catalog must equal that endpoint's own source catalog; all other
roles must be complete Linux x86-64 ELF executables. Each baseline config and
manifest has an explicit caller-supplied SHA256; both executables also have
explicit pins, with the Rust oracle's pin fixed above. Whole original release
qualification is a separate source/build/install relationship and is not
inferred from a valid protocol bundle.

Supply the actual reference installation's config and manifest. If that
installation has not been recovered, this gate remains unexecuted. Combining
current executable roles with an old catalog would be a separate protocol
fixture; this entry neither constructs such a fixture nor certifies it as the
original release.

## Exact preserved execution

The following original Hepta inputs are pinned by the new entry:

| Original input | SHA256 |
| --- | --- |
| tools/qualify_hia_mcp_service_protocol.py | 058266f4e6bde42896febc93bdb6aeccd232f3927e0821985f80437007425564 |
| tools/read_hia_mcp_service_protocol.py | 8313f775e0ed010561a4ed815dd6ee852c6709b7a5584ce8dabc6be2a1a1c706 |
| tests/hia_mcp_stream_cases.py | 6b524d259d0c5ce17cbd87cc33ea79a3075bab290e5d59b62cb37748b54012cc |
| tests/fixtures/hia_mcp_sdk_wire_cases.json | 2b0b8b4d0df13384ee99d0809449748ef24c0c26931c9c8636b8892e2ca6b2e8 |
| tests/fixtures/hia_mcp_sdk_wire_profiles.json | c449aec12a7fd41d5b46af7cb4348ddf61a29743c2c635330633a25ca96348f3 |

The original qualifier builds and runs all 1050 frozen envelopes, 8 framing
cases, 62 adversarial stream cases and 26 post-initialization control cases.
The complete raw input inventory is 203211289 bytes. The entry independently
checks the 1146 names and indexes. It keeps the original four-worker execution,
15-second ordinary case timeout and 90-second stream timeout.

At each original `subprocess.run` boundary, the entry checks the original argv,
case directory, complete stdin, timeout, output capture mode and endpoint PATH.
For the native side it passes the exact original argv. For the reference side
it selects the separately supplied reference manifest and a fresh case config
copied from the reference baseline. As in the original qualifier, only
`state_dir` and `controller_workspace_roots` vary per case. It then calls the
actual original subprocess function once. No case result is synthesized.

The original runner report is retained unchanged. Each of the 2292 actual
process calls also has a launch sidecar that records its selected executable,
manifest, config, complete stdin, original and actual argv, original timeout,
stdout/stderr byte identities, and exit code. A missing, timed-out or repeated
launch cannot become a successful readback.

## Independent readback boundary

The original reader checks completed execution, the fixed reference binary
pin, frozen corpus/profile hashes, all indexes and complete input bytes,
stdout-to-message equality, stderr byte counts, exact response comparison,
request IDs, duplicate multiplicity and exit status. It preserves its original
rule that only pipelined stream responses may be compared without completion
order; the raw order is retained.

That reader does not independently bind the actual process argv or the two
endpoint config/manifest/role inventories. The new outer readback adds these
checks for every launch and re-reads all selected endpoint bytes and all five
frozen gate inputs after the original reader finishes. Both checks must pass.
The result is explicitly a **dual-manifest protocol profile**, not a green
result for the original single-manifest execution or the historical F/D gate.

## Invocation

Use complete, clean source checkouts and Python `-I -B`. The Runtime object
database must contain the frozen reference commit and catalog blob. The current
native service/config/manifest should come from the passing current-native
installed consumer at the same selected Hepta and Runtime commits.

```sh
python3 -I -B /absolute/runtime/tests/hia_current_native_protocol.py \
  --runtime-source /absolute/runtime \
  --expected-runtime-source "$HIA_PROTOCOL_RUNTIME_COMMIT" \
  --hepta /absolute/hepta \
  --expected-hepta-source "$HIA_PROTOCOL_HEPTA_COMMIT" \
  --reference /absolute/frozen-reference/hepta-runtime \
  --reference-config /absolute/frozen-reference/runtime-config.json \
  --reference-config-sha256 "$HIA_PROTOCOL_REFERENCE_CONFIG_SHA256" \
  --reference-manifest /absolute/frozen-reference/hia-controller.json \
  --reference-manifest-sha256 "$HIA_PROTOCOL_REFERENCE_MANIFEST_SHA256" \
  --service /absolute/current-install/hia-mcp-service \
  --service-sha256 "$HIA_PROTOCOL_NATIVE_SERVICE_SHA256" \
  --native-config /absolute/current-install/runtime-config.json \
  --native-config-sha256 "$HIA_PROTOCOL_NATIVE_CONFIG_SHA256" \
  --native-manifest /absolute/current-install/hia-controller.json \
  --native-manifest-sha256 "$HIA_PROTOCOL_NATIVE_MANIFEST_SHA256" \
  --output /absolute/new-protocol-output
```

Paths in this example denote the selected actual files, including the nested
controller directory if the installation uses one. The output directory must
be fresh and outside both source checkouts. Retain `report.json`, the original
runner's complete evidence directory, and `original-independent-readback.json`.
The profile does not qualify accepted business jobs, post-publication
cancellation, all general Runtime handlers, or the whole native Worker.

Boundary controls:

```sh
python3 -I -B tests/test_hia_current_native_protocol.py -v
```
