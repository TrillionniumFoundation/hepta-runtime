# Owned-buffer weight transaction for HIA

This research component implements copy, parameter replacement, and complete rollback in HIA byte operations. It is a source contribution for a fixed F32 adapter layout. It does not add an MCP tool or change an installed Runtime profile.

The kernel consumes an original image and a complete candidate, checks the protected region and finite edited words, copies the original into a distinct working allocation, applies the candidate's 768 F32 words, and snapshots the actual working allocation. Two explicit host decisions determine whether the kernel retains that image or restores all 9,988 original bytes. [ABI.md](ABI.md) specifies the input, output and return values.

## Relationship to existing Runtime facilities

Runtime already provides immutable safetensors patch/restore, model inspection and sessions, and resident worker operations. See [native artifacts](../../docs/weight-runtime/NATIVE_ARTIFACTS.md), [worker ownership](../../docs/weight-runtime/RUST_OWNER.md), and the completed [B49 saved-quality bridge](../wsp_b49_saved_quality_formal_bridge_20261222_0b80/README.zh.md). This component supplies a different primitive: a three-allocation F32 transaction with observable intermediate and final memory images.

| Layer | Responsibility |
| --- | --- |
| Agent and mathematical planner | Select a semantic intervention and a finite candidate under a declared objective |
| Host admission | Bind exact input identities, edit scope, norm evidence, quality evidence and resource limits |
| This HIA kernel | Validate byte structure, perform the memory edit, and retain or restore the full original image |
| Existing artifact tools | Create immutable file artifacts and restore them through their recorded identities |
| Independent evaluation | Determine whether the exact candidate improves the declared task and preserves required behavior |

The kernel receives decisions; it does not calculate a norm, model quality or NDU. The host must reject an inadmissible candidate before a normal adoption transaction. A separately declared rollback diagnostic may deliberately pass a false decision to observe the full apply-and-restore path.

## Qualification scope

The source is an exact copy of the previously compiled and executed research kernel: 15,839 bytes, SHA-256 `83834941c9b971404c587dd83b238c59541ce1686e7e9032475fcb8ae8b03a9d`. That isolated qualification completed one build and 39 native controls: 8 retain paths, 4 full restore paths, and 27 refusals before any payload write. Three restore controls changed every edited word before restoration. The successful event was followed by a separate complete saved-byte review. It established these fixed controls, not arbitrary compiler correctness or model improvement.

The compiled image and the original complete control archive remain in the private experiment record. This public source package contains no original weights, candidate tensors, saved model outputs, account information or private filesystem paths. No new build or native execution is attributed to this source copy. Rust production code, installed services and existing experiment identities are unchanged.

## Integration requirements

An executor must bind the exact compiled source and image, ensure that the input, output and work allocations are valid and disjoint, and preserve the original input throughout the call. It must read back the complete output and actual work allocation, check all metadata and guards, and retain the original process outcome. A successful return alone is insufficient.

For a file transaction, use the validated applied snapshot as the replacement-byte source for the existing immutable artifact API, read back the resulting full artifact, and require equality with the complete candidate. Restore through the original artifact identity and require complete equality with the original image. File publication, generation management and crash recovery remain the responsibilities of their existing owners.

Actual model evaluation and transaction validation are separate stages. Unknown provenance or an unavailable quality result cannot be turned into a true decision. An experiment may report a successful rollback while reporting that the candidate failed its task.

## Source status

This package is isolated research source based on Runtime commit `7ecbf56d169ca540301dce9fa6e031901cc162c0`. It has no automatic launch, retry, installation or production adoption path. Its exact-byte source review is separate from the repository's Rust release gates. See [SOURCE_MANIFEST.json](SOURCE_MANIFEST.json).
