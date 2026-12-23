# Fixed saved-output host bridge: source-only candidate

This directory is a reviewable host adapter for the unchanged v412 image. It
is not wired to `hia_evaluate`, a model worker or production state. The only
Runtime route added is read-only `weight_saved_output_describe`. Read the
[integration contract](../../docs/weight-runtime/SAVED_OUTPUT_HIA_V1.md) first.

## Preserved implementation

`native_observer.py`, `reference.py`, `verify_buffers.py` and
`qualified_v412.image.bin` are exact historical files. `contract.py` projects
only the original layout constants needed by the reference, without private
inputs or their identities. `BUNDLE.json` binds every implementation file
consumed by `bridge_once.py`, including the HIA source and ABI under `src/mcp`.

The bridge compiles nothing. Its Python is host orchestration; the fixed native
image implements the HIA check and memory stores. The independent reference
cannot substitute for a missing native return. No candidate is retained. A
subset pass writes only a witness; a subset failure may apply and then fully
restore an ephemeral buffer. Neither writes a model checkpoint.

## Exact invocation

The owner creates a fresh private job directory, mode `0700`, containing:

* `REQUEST.json`, bound by the complete request SHA argument;
* `packet.bin`, the complete 28,800-byte packet;
* `PACKET_CUSTODY.json`, packet/adapter hashes and declared upstream identities;
* `HOST_CONTEXT.json`, fresh interpreter and system-file pins.

Working directory must equal that job directory. The exact argument order is:

```text
/canonical/pinned/python -I -S -B /reviewed/runtime/qualification/weight_saved_output_v1/bridge_once.py --request /owned/job/REQUEST.json <complete-request-sha256> <complete-BUNDLE.json-sha256>
```

Use the existing Runtime durable process owner with one CPU, an outer
180-second wall limit and 768 MiB memory allowance. Its policy must permit the
reviewed interpreter/source and new output location. This package grants no
such policy. Do not invoke through a scalar HIA profile or slot.

All outputs are under `/owned/job/event/`: `RESULT.json`, `COST_FINAL.json`,
original `CHILD.stdout.bin` and `CHILD.stderr.bin`, `call.output.bin`, and all
`call.{source,output,workspace}.allocation.{before,after}.bin` files. Source,
request, expected full buffers, and before/after context records are retained.
A prior event directory is refused, including a prior failure. No automatic
cleanup, retry or adoption occurs.

The request has exactly this shape; the example is deliberately not executable:

```json
{
  "schema": "hepta.weight.saved-output-host-request.v1",
  "profile": "hepta.weight.saved-output-owned.v1",
  "execute": false,
  "packet": {"name": "packet.bin", "bytes": 28800, "sha256": "<complete packet hash>"},
  "custody": {"name": "PACKET_CUSTODY.json", "bytes": 0, "sha256": "<complete receipt hash>"},
  "host_context": {"name": "HOST_CONTEXT.json", "bytes": 0, "sha256": "<complete context hash>"}
}
```

Only a new owner-authorized exact request may set `execute=true`. It does not
reinterpret an old false template. Extra fields are rejected. All inputs have
fixed basenames under the job directory, no symlinks, and stable identities.

`HOST_CONTEXT.json` has exactly `schema`, `python` and `allowed_files` keys.
Its schema is `hepta.weight.saved-output-host-context.v1`. `python` is an exact
`{path,bytes,sha256}` record for the canonical interpreter, also present in the
unique `allowed_files` list. Limits are 4,096 files, 512 MiB per file and 2 GiB
total. Every mapped file reported by the observer must match a current
observation. Do not inherit old inode/timestamp claims; this event observes its
own identity and checks it again afterward. This mapping allowlist does not
prove complete Python import closure.

`PACKET_CUSTODY.json` has schema `hepta.weight.saved-output-packet-custody.v1`,
`kind` equal to `SAVED_MODEL_OUTPUTS` or `SYNTHETIC_CONTROL`, and six hashes:
`packet_sha256`, `original_adapter_sha256`, `candidate_adapter_sha256`,
`upstream_output_receipt_sha256`, `original_labels_receipt_sha256` and
`original_masks_receipt_sha256`. The last three are declared identities with
external proof obligations. No custody Boolean establishes full quality,
adoption, norm containment or trusted model provenance.

## Predeclared verification, not run for this adapter

Run Rust formatting and the three module tests plus router metadata test using
the pinned toolchain and designated dev host in root `AGENTS.md`. They check
metadata, exact embedded source, unknown-field rejection and the absence of an
execution handler. The ten standard-library host tests invoke no native code.
Fault injection covers timeout, parent-wait interruption, nonzero child exit and
invalid stdout; no live process-cancellation qualification is claimed:

```text
/canonical/pinned/python -I -S -B /reviewed/runtime/qualification/weight_saved_output_v1/test_host_contract.py
```

Only two synthetic bridge smoke calls are proposed, not a repeat of the old
52 controls. After binding the host, prepare byte-only inputs with:

```text
/canonical/pinned/python -I -S -B /reviewed/runtime/qualification/weight_saved_output_v1/prepare_smoke_inputs.py --output /new/private/smoke --host-context /reviewed/HOST_CONTEXT.json --expected-context-sha256 <whole-context-sha256>
```

This creates `unknown` and `restore` directories and false request templates.
It imports neither the reference nor observer. Packets use dummy byte images,
not real safetensors or model artifacts. All-zero raw guard channels are
synthetic profile inputs, not claimed probability distributions from a model.

Both cases use a visible finite A-word edit and fit counts 0 to 1. `unknown`
preserves all guard words and expects status 14: only the last 128 output bytes
change. `restore` changes the first PRICE guard word at row 32 and expects
status 8: applied image differs and every final workspace byte equals original.
For each case the owner creates a separate true `REQUEST.json` by changing
only `execute`, freezes its SHA, and uses the exact command above. Keep the
false templates and all failures. Two native entry calls, zero compiles,
zero models and zero adoption is the entire smoke protocol.

This proposal has not run these unit tests, the packet preparer, the host
bridge, native code or Rust build tools. The historical v412 52-case evidence
is a separate completed event and is reused as provenance only.
