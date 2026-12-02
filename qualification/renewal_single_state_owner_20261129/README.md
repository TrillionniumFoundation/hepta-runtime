# One fixed-state execution adapter

This small adapter uses the unchanged original Linux supervisor (SHA 8757bcae47d800b077085b07a9d053e4231071c062ca97b44ef2c2e3c1206d9a) and unchanged numerical reader API (SHA 96520388e7712c8a8e52626e4493147f24f0f6e3f0bbc8c930728ba56151c759). It does not modify their ownership/reap implementation or create a generic execution service.

The dedicated entry calls the scientific execute(config, protocol_sha256) with exactly two arguments, after the original runtime_record(control_path, control_sha) with exactly two arguments. Its source, current profile, complete scientific protocol, new native ELF and old native dump are all separately pinned. A caller cannot select another state or source by merely changing a digest in the request: it must equal the frozen owner protocol.

The original supervisor is called with90wall seconds and30cleanup seconds. Its old480/540 fields are never treated as this study's budget. The child lowers selfCPU to60/65 and checks cumulative scienceCPU plus waited native-childCPU against60, entrywall90. The owner independently checks its own cumulative CPU plus complete waited scienceCPU against60 and its entrywall against90, including archive readback. Failure/unknown cleanup prevents artifact inspection and qualification. FinalOSteardown is outside the snapshot and explicitly unknown.

There are ten fixed artifacts: CONFIG, observed numerical capsule, and the eight one-state science files. Only a complete result with confirmed inner cleanup may be packaged. The child writes one bounded privateZIP and verifies every member against current diskbytes, then fsyncs a summary. The owner waits for the entire group, independently verifies theZIP and every member, and binds the exact scientific RESULT. Duplicate members, unknown files/directories, symlinks, changed extents and byte mismatches fail.

A complete numerical mismatch can be a successfully delivered diagnostic. The causal-chain flag remains separate. Neither status changes original215strict0/5, grants adoption, or writes weights.

Public CI uses a real original supervisor and numerical helper, a real short child, and a manufactured two-argument program producing the exact ten-file layout. It exercises entry→package→reap→independent owner readback and corrupts the archive after cleanup. Its scientific/native count claims are visibly manufactured; actual model/native-trace calls are zero. A control timeout is UNKNOWN, not evidence of cleanup. Actual use requires a separately frozen current profile, source protocol and original h terminal exit0.
