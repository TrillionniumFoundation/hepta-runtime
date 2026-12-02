# Fixed ScaleNet PT retained research trial

This adds a separate, fixed research route to the existing Runtime session and cohort owner. It edits only center[3,64] and head.0.weight/head.1.weight/head.2.weight[16,64], a total of 3264 F32 words. It never changes the generic 1024-element editor or the 1 MiB request limit.

## Authority and bytes

The request selects `scalenet_fixed_pt_research_trial_v1` and contains only the server-owned session ID, complete capsule SHA and the operation's original intent identifiers. The retained safetensors capsule has exactly parent_pt U8 and candidate_f32 F32[3264], with no metadata, aliases, gaps or unindexed bytes. Complete capsule hashing and current owner/policy checks occur before and after source admission.

The byte core authenticates one of two original complete PT files, every ZIP member and the compiled thirty-tensor mapping. All four mutable storages must be nonaliasing, F32, contiguous and complete. Original source layout pins are currently **pending**, so original positive admission is refused. The distinct public-fixture type is available to manufactured qualification and cannot supply production original-source authority.

The proposal is an externally supplied research claim. This route does not run CCA, a native optimizer, a model, an encoder, a task evaluator or a PyTorch loader. It does not consume a native VerifiedPlan. The four payloads and their authenticated CRC fields are the only byte ranges that may change; opaque pickle, all other tensor bytes and ZIP metadata are protected. The complete candidate is reparsed and every CRC checked.

## Retained transaction

- Prepare authenticates and returns an immutable byte intent without a journal or publication.
- Roundtrip requires that exact intent, reserves the existing quota slots, durably writes the complete original PT and its manifest, fsyncs them and verifies readback before any candidate publication.
- Candidate publication and every compensation remain inside the existing retained cohort owner and effect fence. Caller cancellation does not drop that owner.
- The candidate is independently reread and reconstructed through the fixed transform. An unreadable or corrupted candidate cannot prevent recovery from an authenticated original reservation.
- Every attempted publication is followed by the complete original inverse. The inverse renames its already reserved slot and requires no new quota, source session or input file.
- Recovery validates the original journal under the same current owner/policy and byte implementation. It never reruns an uncertain candidate. Completed receipts are immutable and repeatable, including a prior inverse-rename acknowledgement error.
- Loss or corruption of the reserved original remains UNKNOWN and prohibits candidate replay. This does not promise liveness under arbitrary storage failure, hostile same-UID modification, or policy/implementation rotation.

Artifacts are new private research copies. Training files and live pointers remain unchanged. A successful byte roundtrip is neither scientific quality, native planning nor adoption permission.

## Qualification

The separately frozen byte core source c698e09a49a39df01283b963bf27f39be54e04bb passed nine Rust controls and one actual manufactured Torch2.6.0+cpu complete-PT study (run46382878623/job141725950608). The latter created a real 30-tensor, 36-member 4,182,829-byte PT, ran three native byte processes and loaded parent/candidate/restored with weights_only three times. Eleven independent byte/layout/alias/inverse/rejection gates passed. It used zero original checkpoints and zero forwards. Its original format-only and sha2 compilation failures are retained, not relabelled.

This branch adds eleven necessary root controls: five actual retained file/SIGKILL/quota/ack/cancellation controls, four source/wire/real MCP owner/fence controls, and two changed request-compatibility controls. Resource controls use deterministic public ZIP bytes and do not claim PyTorch loading. The separate real Torch study is the format interoperability evidence. No original positive MCP trial, original weights, model quality or deployment is claimed.

The exact source map and original root Cargo hashes are checked before compilation. Official rustfmt changes are retained as a pre-build failure and must be committed before any control runs.
