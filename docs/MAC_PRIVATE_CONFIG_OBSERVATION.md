# Bind a startup receipt to its live Mac process

`deploy/mac_private_config_observer.py` connects the existing private startup
receipt to OS observations. It preserves the runtime binary, public tools and
the config-only `mac_hia_activation.py` transition contract.

## Inputs and observation

The operator supplies an exact PID, expected binary SHA-256, expected complete
configuration SHA-256, canonical controller state directory and original receipt
filename. Pins must come from the reviewed candidate; a supplied digest does
not itself establish source/build provenance.

The native adapter requires the existing non-root macOS login. It reads Darwin
`PROC_PIDTBSDINFO` before and after observation, including the process start time
in seconds and microseconds, and reads `proc_pidpath`. A repeated PID or a
seconds-only display is insufficient. The ABI size and complete response are
checked. These fields are defined in
[Apple's proc_info.h](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/proc_info.h)
and populated in [proc_info.c](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/proc_info.c).

The receipt must identify that PID and UID, have its original random instance
filename, and have been created after this process started and before observation
began. Raw input length and SHA-256 must match all pinned configuration bytes.
The normalized configuration digest remains a producer field; Python does not
claim to reproduce Rust serialization or normalization independently.

A bounded `lsof` query selects the pinned image and two controller lock paths
for that PID. The image device/inode must equal the measured file. Both original
lock device/inode pairs must occur as numeric descriptors in that process.
Separate nonblocking lock probes must observe contention. An I/O error is not
contention. An available lock is immediately released and causes refusal.
Combining open descriptors, producer receipt and contention relies on the
reviewed producer's lock lifetime; contention alone does not identify its holder.
Both output pipes are limited to 64 KiB during collection. The ten-second
observation budget reserves its final second for terminating and reaping the
owned probe. Image SHA-256 is computed incrementally with a 1 MiB read buffer;
the image bytes are not retained in memory.

Each pathname component is opened without following symlinks. State and receipt
directories must be owned mode 0700. Receipt and configuration must be owned
mode 0600, regular and single-link. The image must be owned, executable and not
group/world writable or set-ID. Complete bytes and file metadata are checked
again after OS observations, as are directory and process identities. Replaced
paths, changed bytes, PID reuse and vanished processes fail.

This narrow profile requires explicit canonical `state_dir` bytes in the raw
configuration. It does not guess omitted defaults or accept aliases that Rust
might normalize differently.

## Use with an independently owned candidate

Start the source-qualified candidate with its existing
`--runtime-private-config-receipt` flag. Keep the original process under its
driver's custody and select its one newly published receipt. Run:

```sh
python3 -B deploy/mac_private_config_observer.py \
  --pid "$candidate_pid" \
  --binary "$candidate_binary" --binary-sha256 "$candidate_binary_sha256" \
  --config "$candidate_config" --config-sha256 "$candidate_config_sha256" \
  --state "$candidate_state" --receipt "$original_receipt" \
  --output "$private_observation_file"
```

The output parent must already be private mode 0700. Output is created exclusively
with mode 0600 through that same verified parent descriptor, followed by sync
and pathname revalidation. A failed publication can leave its original report;
its filename alone is not a successful publication acknowledgement. The report
retains the receipt, original NUL-delimited `lsof`
bytes as hex, measured identities and observation interval. It contains hashes
but no raw configuration or process arguments.

The driver must independently bind actual MCP responses to this same process
and interval. Initialization is not listener readiness. After process exit,
retain the historical evidence without claiming current liveness. The observer
never starts a replacement process or repeats a business request.

## Scope and qualification

The trust model is a source-qualified producer and cooperating code under one
login. This is not a signature or protection from malicious code with that UID.
Image-file custody is observed, not every resident instruction. Clock changes
that invalidate receipt timing cause refusal. An observation describes its
interval, not future liveness.
BSD process start time identifies the process lifetime, not each same-PID
`exec` generation. This observation additionally depends on the reviewed
producer remaining that process; it cannot independently prove an arbitrary
same-UID exec history. Repeated descriptor snapshots are not an atomic snapshot
of the entire filesystem namespace.

The schema is `hepta.mac.private-config-observation.v1`, with status `observed`.
It cannot satisfy the old activation helper's separate `verified` admission
by renaming or relabeling it. Service selection, state migration, original owner
preservation, writer coordination, rollback and independent recovery need an
installation protocol qualified for the candidate binary and catalog.

`tests/mac_private_config_observer_tests.py` uses real files and lock contention
with synthetic process records. Its controls cover exact byte pins, stale/future
receipts, filename/PID mismatch, duplicate JSON, invalid numeric types, absent
or replaced descriptors, changed image inodes, microsecond PID reuse, changed
configuration, unsafe modes, hard links, symlinks and I/O errors. Such tests are
also paired with bounded stream/timeout controls, streaming image hashing and
private-parent publication/rebinding checks. These controls are
distinct from native qualification, which must retain the real candidate image,
original startup receipt, process observation and actual MCP responses.
