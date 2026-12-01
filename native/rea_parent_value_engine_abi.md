# Private REA parent and owned Value capability

This successor is under construction. Its final qualification must execute the image emitted by the new HIA emitter. Earlier GNU reference adapters establish only their explicitly recorded development behavior. The default route has not changed.

## Fixed construction

The private emitter request is 24 bytes: HRPEPQ02, u64 version 2, and zero. The exact output begins with a 104-byte HRPEPK02 frame: magic, version 2, header extent 104, flat extent, followed by nine u64 entry offsets in the order below. The flat bytes immediately follow that header. The author binds the complete mechanical source, flat bytes, offsets and HIA authoring closure. GNU assembly is an independent encoding reference; production construction uses the admitted HIA emitter.

| Entry | System V arguments | Result |
| --- | --- | --- |
| create | configuration pointer, exact extent 160 | owned parent pointer or negative errno |
| start | parent | zero or negative errno |
| cancel | parent | zero or negative errno |
| poll | parent, output pointer, extent at least 224 | 224-byte HRAPO002 frame or negative errno |
| release | parent | zero only after actual joins and HIA release acknowledgement |
| destroy | parent | zero after all remaining owned parent resources are freed |
| take_value | successful terminal parent | transferred owned Value pointer or negative errno |
| value_step | owned Value, output pointer, output capacity | exact HRAVFR01 frame plus payload, or negative errno |
| value_destroy | exclusively owned Value | zero after its actual arena and handle are freed |

Configuration HREACG04 has version 4. The other fields preserve the original closed child/pipe contract: supervision HIA entry, numeric Value HIA entry, actual child PID, three admitted pipe descriptors, framed input header and bytes, original reply limit and deadline, generation and identity. Offsets 128 and 136 hold the complete Value decoder and finalizer entries. Offsets 144 and 152 are zero. Code pointers are actual verified immutable image captures held by the runtime, never public JSON parameters.

## Supervision and deadline

The stdout reader constructs the entire owned Value, including decoding, complete numeric admission, RawValue contexts, key ordering and duplicate selection. This work completes within the original worker supervision phase. The original cancellation, kill, wait, sole stdout reader join, stderr join and final release order remains in the HIA supervision policy.

Canonical serialization happens after that phase. It is not inserted into the worker's original timeout. The later public response continuation must use its actual caller lifecycle and retain the Value until its final serialization step or cancellation cleanup ends.

HRAPO002 preserves the former 224-byte supervision observations. Its two old canonical-pointer/length cells are zero. A successful tree can only leave the parent through take_value. A failed supervision result cannot transfer a Value even when stdout happened to parse successfully.

## One-time ownership transfer

take_value requires actual terminal success, HIA release acknowledgement, and all four kernel clear-TID words at zero. It moves the real decoder arena and finalizer sequence into the already-owned 64 KiB input scratch, now used as a private Value handle. No copying or reparsing of canonical JSON occurs.

The parent clears the transferred mapping fields and marks the transfer consumed. A repeated take returns EALREADY. The parent can then be destroyed completely, closing its descriptors and freeing its packet, thread stacks, numeric scratch, policy state and other mappings. The Value arena remains valid independently.

The outer runtime must retain the verified finalizer image for the lifetime of every transferred Value. No public field can provide a pointer, descriptor, image entry, arena offset or private handle. Calls on one parent or Value are exclusive; destruction must not race an API call. Each output view is a distinct valid writable allocation and must not overlap the private handle, arena, or retained code images. These pointer/view lifetimes are closed native-caller preconditions, not public pointer admission.

## Serialization continuation

value_step asks the already-admitted finalizer for at most 65,536 bytes. The output capacity must be at least 72 bytes; 64 bytes are the HRAVFR01 header and the remainder is the payload budget, capped at 65,536. Each successful call advances exactly one finalizer sequence. The mechanical layer verifies the exact result extent, immutable root/arena identity, accepted sequence and cumulative byte count.

Phase 2 means another step is needed. Phase 3 means serialization completed; another step returns EALREADY. There is no new canonical-output length cap. The original wire reply limit governs input, and the finalizer preserves the locked Value serialization rules.

The caller checks its real cancellation or drop state between continuations. It must not use the earlier worker deadline as a new deadline for this later stage.

## Destruction and failure

value_destroy is valid for an unfinished, completed or protocol-failed Value when its owner is exclusive and no step remains in flight. It frees the held arena and handle exactly once. A partial munmap failure remains a sticky failure; the capability does not claim release or retry an unknown operation.

Malformed external frames, failed joins, unknown wait outcomes and failed allocation paths retain the existing explicit refusal behavior. Valid private workspaces come from the same retained decoder instance. This API is not an arbitrary mutable-tree validator.

## Qualification scope

The complete decoder/finalizer already has a separate 1,533-input, 2,823-observation, 15,933-call native comparison against the locked actual Rust Value reference. That result does not by itself establish this ownership transfer, the default public route, maximum reply performance, or large-number cancellation.

The successor requires the retained 14 reader controls, unchanged four original Rust transport methods, actual one-time-transfer/drop controls, maximum reply measurements and final default/public integration. Each scope retains its own source identities, prior failures and full actual evidence.
