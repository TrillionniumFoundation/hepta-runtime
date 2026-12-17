# Private native network Value continuation

This component moves the network JSON-or-text data path's child selection and request construction into HIA. The continuation invokes four fixed pure children: the Python JSON classifier, the text quoting owner, the strict UTF-8/UTF-32 wire owner, and the retained Python Value owner. All four children execute native images. Python remains the development transport and independent reference observer.

The component has no command, filesystem collection, SSH, process ownership, public route, service or deployment operations. It does not register `network_inspect`. Its B3 compiler is development-only. Installed, production, whole-runtime and old-stack-removal qualification remain false.

## Validation

The current v3 source passed **3,868 real native calls**, with every return value, complete output buffer and complete workspace buffer matched against IndependentMachine. **448 full original data paths** passed: 228 accepted JSON and 220 text fallbacks. Their exact native child inputs are constructed by the HIA actor, and their child selection is decided by that actor.

| Native member | Actual current calls |
|---|---:|
| Continuation actor | 2,266 |
| Python JSON classifier | 463 |
| Text quoting | 224 |
| UTF-8/UTF-32 wire | 459 |
| Retained Python Value | 456 |

The guarded run completed with a durable exit-0 terminal state. Twelve optimized-Python attempts across the three current development entry points were rejected before output creation. Earlier v2 results are retained as history; none is used to qualify this changed v3 source.

The native actor source is 101,334 bytes, SHA256 `11b41923f0eea86c436530dab0258b3ff73c6d2f70c58993a81e1e031bcf8d2d`. Its actual B3-produced image is 145,516 bytes, SHA256 `e09f47eda48d9b9a33e7404eea7e29e46f1418c6518a21e0af03ac6b7a336025`. The native application observer has guarded buffers and a 10-second CPU limit. IndependentMachine uses a 64-million-step observation budget. Both execute the same frozen HIA source, and the comparison includes the complete initial/final buffers, return value and untouched tails.

The original reference remains the unchanged `NETWORK_CODE.run()` function from `src/mcp/runtime/inspect.rs`, SHA256 `be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2`. Only its subprocess operation is replaced by fixed fixture data. The final native Value frame must match the original sorted ASCII JSON bytes, Python type and truth value. The application path uses native-produced bytes throughout; the Python driver handles framing and a fixed selector-to-image table.

## Pure child contract

| Selector | Fixed child | Input produced by the actor |
|---:|---|---|
| 1 | Python JSON classifier | `NINPYQ01`, integer limit 4,300, requested depth capacity, complete original UTF-8 |
| 2 | Text quoting | `NINTQ001` operation 3, classifier's complete stripped fallback text |
| 3 | UTF-8/UTF-32 wire | `NINPVQ01`, requested parse/encode budgets, complete accepted or quoted JSON |
| 4 | Python Value | Exact `HPYJSQ01` operation-3 publication from the wire child |

Accepted JSON follows selectors `1, 3, 4`. Original syntax or integer-limit fallback follows `1, 2, 3, 4`. Classifier depth-capacity status 2 terminates as unclassified and invokes no Value child. Native Value diagnostics also terminate as unclassified. Neither is relabeled as original Python text fallback, because the original interpreter's resource exception boundary is not qualified by the native budgets.

Only fixed named children are admitted by the development driver, with source and image identities checked before and after the run. The actor validates the returned framing, selector-specific fields, sequence and published extent. It is not a cryptographic child-response authenticator. The future production caller must preserve the trusted child binding; arbitrary well-framed response injection is not an original-semantics contract. Synthetic capacity fixtures are explicitly labeled and are not counted as original Value equivalence.

## Application request

The application entry receives separate input, output and workspace views and returns a 32-bit value. Every word below is an unsigned little-endian 64-bit value. A request is exactly 96 bytes plus its declared payload.

| Offset | Field | Start, command 1 | Deliver, command 2 |
|---:|---|---|---|
| 0 | Magic | Eight bytes `NINVAQ01` | Same |
| 8 | Command | 1 | 2 |
| 16 | Child sequence | 0 | Sequence from the pending invocation |
| 24 | Child return value | 0 | Exact native 32-bit return value |
| 32 | Integer digit limit | 4,300 | 0 |
| 40 | Classifier depth capacity | 1–20,000 | 0 |
| 48 | Value parse budget | 1–20,000 | 0 |
| 56 | Value encode budget | 1–20,000 | 0 |
| 64, 72, 80 | Reserved | 0 | 0 |
| 88 | Payload bytes | Exact following UTF-8 byte length | Exact child publication byte length |
| 96 | Payload | Strict UTF-8 text | Complete child publication |

Strict UTF-8 validation precedes start mutation. With the minimum output and declared workspace available, invalid framing, invalid state and invalid child responses return `0xffffffff` without output or workspace mutation. Output smaller than 64 bytes returns `0xfffffffe` without mutation. Nonzero restored workspace is admitted for a fresh owner, then its declared header is initialized before use.

## Application publication

Every admitted publication starts with `NINVAR01`. The application returns 64; the complete output extent is `64 + payload_bytes`, which the caller must read from offset 56. Bytes beyond that extent remain unchanged.

| Offset | Field |
|---:|---|
| 0 | Eight bytes `NINVAR01` |
| 8 | Kind |
| 16 | Current child sequence, zero for caller growth requests |
| 24 | Child selector, zero for caller growth requests |
| 32 | Child output capacity; required caller capacity for kind 4/5; unclassified reason for kind 6 |
| 40 | Child workspace capacity, zero outside invocation |
| 48 | Final child return value, zero during invocation or growth |
| 56 | Exact following payload bytes |
| 64 | Complete child request or final child publication |

| Kind | Meaning |
|---:|---|
| 2 | Invoke the fixed child with the published input and capacities |
| 0 | Complete Value result; payload is the exact `HPYJSR01` kind-1 publication |
| 4 | Grow caller workspace to the exact required bytes, preserve its existing bytes, and retry the identical request |
| 5 | Grow caller output to the exact required bytes and retry the identical request |
| 6 | Unclassified; retain the exact capacity/diagnostic publication or bare child return value. Reason 0 describes the child outcome; reason 1 means the continuation's sequence space is exhausted. |

The caller must provide at least the requested child capacities. A normal child's returned length must equal its complete supplied publication and cannot exceed the actor's requested child output capacity. `HGRWS002` records from children 1–3 must request a strict increase. The actor reissues the same child input with the exact new capacity and a new sequence. The retained Value child does not use that growth format; its original bare short/invalid returns are preserved as unclassified.

## Continuation state and replay

The workspace header uses `NINVAW01`. For an initial input of `n` bytes, the initial required capacity is `744 + 49*n`. The first 512 bytes are state, followed by the original input, a bounded child-request region and a separately owned reply region. The request region accounts for the largest UTF-32 frame after text quoting. A larger valid child publication may request exact reply-region growth before it is copied.

A pending child owns one positive sequence. A malformed or mismatched delivery does not consume it. A valid delivery is cached byte for byte before the actor advances. If output growth is required after acceptance, retrying the identical delivery resumes from the cached reply. Changing any cached return value or payload is rejected.

An exact duplicate of the most recently accepted delivery while a newer child is pending replays the same newer invocation and sequence; it does not allocate another sequence or modify workspace. Exact final-delivery replay is also stable. Older deliveries are rejected. Starting again on a complete owner preserves a monotonically increasing sequence counter, so the previous transaction's response cannot satisfy the new pending sequence. Starting on an active owner is rejected. Starting on a complete owner whose sequence space is exhausted is rejected before mutation.

When an active continuation accepts a valid response but cannot allocate the next sequence, it closes as kind 6, reason 1. It retains the complete last child publication and clears the pending sequence. Exact replay is stable, including output growth before terminal publication. The last available sequence is still allowed to finish a Value result when no further child is needed. This makes active exhaustion an explicit resource outcome rather than an invalid return after state mutation.

The tests restore exact prior buffer bytes into separate guarded native processes. This establishes the specified continuation state transitions and byte preservation; it does not claim reuse of one physical allocation or authentication across unrelated workspace owners.

## Qualification boundaries

The normal original-comparison profile is the observed Python 3.14.4 interpreter, integer limit 4,300, classifier depth capacity 64, and native parse/encode budgets 128. Original data cases through depth 63 come from the preceding Value package. Its explicitly omitted alternate integer-policy and deeper serializer cases are not recovered by this component. Actual SSH bootstrap depth, original C-stack/resource exceptions, operating-system text decoding and remote command exceptions remain open.

The private protocol controls include nonzero buffers; exact, short and grown owners; stale/wrong/duplicate sequences; start while active; invalid UTF-8; malformed child schemas; response lengths beyond the requested owner; exact child growth; classifier/Value resource uncertainty; and the monotonic counter across completed starts. Seven complete chains from constructed legal near-exhaustion states cover accepted/fallback transitions and successful completion on the last sequence. Two further cases cover exhaustion during child capacity growth. These are boundary fixtures, not a claim that billions of prior operations were executed. Synthetic large Value publications test transport capacity only.

Immediate producer inputs, selected reference files, source images and observer files are captured and checked again. The evidence does not seal every transitive dependency or every in-memory module. Source generation and compilation metadata remain build-only; application qualification is stated by the separate actual-execution report.

## Preserved build history

The first build emitted a 98,839-byte source and a 142,093-byte image. Before application qualification, review added the explicit check that a normal child publication cannot exceed its requested output capacity. The second build emitted a 99,435-byte source and a 143,373-byte image. It passed a 290-call smoke observation and a 3,804-call full-corpus observation, but those tests did not cover active sequence exhaustion.

Independent source review then found that an active v2 owner could cache a legitimate response and change state before refusing to allocate the next sequence. The corrected v3 closes that transition explicitly as unclassified and preserves the accepted publication. A second independent source review confirmed the transition and replay logic, and the current source was rebuilt and executed again against all 448 original cases plus the added exhaustion controls. The old v2 receipts remain byte exact and are labeled as lacking that coverage; they are not transferred to v3. The first build's authoring and receipt remain build-only history.

## Reproduction

Use fresh output directories, the exact fixed sources in `SOURCE_INPUTS.json`, and the development compiler identity captured in the build receipt. There is no installation or service operation.

```sh
python3 -I -B build.py \
  --runtime /path/to/hepta-runtime/hia \
  --hepta /path/to/Hepta \
  --compiler /path/to/B3.image.bin \
  --classifier-owner /path/to/network_python_json_classifier_v1.hepta \
  --output /new/actor-build

python3 -I -B qualify.py \
  --hepta /path/to/Hepta \
  --actor-build /new/actor-build/RESULT.json \
  --value-build /path/to/value-build/RESULT.json \
  --classifier-build /path/to/classifier-build/RESULT.json \
  --text-build /path/to/text-build/RESULT.json \
  --input-corpus ../python-value-chain-v1/receipts/original.request.jsonl \
  --original /path/to/hepta-runtime/src/mcp/runtime/inspect.rs \
  --oracle ../python-value-chain-v1/original_oracle_v3.py \
  --probe ../chain-v1/continuation_probe_v2.py \
  --max-cases 0 \
  --output /new/actor-qualification
```

`--max-cases 0` selects the whole fixed corpus; a positive limit is explicitly reported as a smaller observation. All private protocol controls still run. Development entry points reject optimized Python before creating output. Native request, input, initial/final output/workspace snapshots and guarded observer receipts remain in the isolated qualification directory, with identities recorded in the report.

## Complete evidence in compressed form

The two full execution reports are stored as gzip files with an empty filename, timestamp zero and compression level 9. Their original JSON bytes are preserved exactly. `receipts/qualification-summary.json` records both compressed and uncompressed byte counts, SHA256 and Git blob identities, together with the current counts and historical coverage limit. The v2 smoke report remains a separate, unchanged JSON file.

The current uncompressed report is 4,689,745 bytes, SHA256 `dd6c2ea93b31cf719fac9155cd842a765e83f20b04f2a07284fc1a47d61e88d9`. The historical v2 full report is 4,598,893 bytes, SHA256 `142dc3f5b7a41e09710edf672505e4559f7a0dca0cfffdc20afca69f96568ddd`. Compression does not rerun or expand either qualification scope.

From this component directory, the following read-only check validates the stored and decompressed bytes without writing expanded copies:

```python
import gzip
import hashlib
import json
from pathlib import Path

summary = json.loads(Path("receipts/qualification-summary.json").read_bytes())
for report in summary["reports"]:
    stored = Path(report["path"]).read_bytes()
    assert len(stored) == report["bytes"]
    assert hashlib.sha256(stored).hexdigest() == report["sha256"]
    if report.get("encoding") == "gzip":
        raw = gzip.decompress(stored)
        assert len(raw) == report["uncompressed"]["bytes"]
        assert hashlib.sha256(raw).hexdigest() == report["uncompressed"]["sha256"]
        assert json.loads(raw)["native_calls"] == report["native_calls"]
```
