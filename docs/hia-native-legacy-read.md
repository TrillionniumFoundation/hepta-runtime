# Native direct system and Python read continuation

This component executes the two original direct legacy branches of
`runtime/jobs.rs::read_job`. Its private input is the complete admitted
`PJOOQ001`/`PJOGR001` frame, with kind 1, pool 0, and binding plan 4 (system)
or 5 (Python). The outer public dispatcher, host configuration lookup, local
record I/O, audit completion, and final public response are separate owners.

The production source is a new HIA continuation, a fixed-command HIA
materializer, and a new Linux x86-64 `.text` mechanical carrier. The original
legacy wire, SSH command, transport result, Value, and JSON diagnostic HIA
sources remain byte-for-byte unchanged. The original production files and
their earlier qualification evidence are not overwritten.

## Preserved execution rules

| Rule | System read | Python read |
|---|---|---|
| Fixed command | `sudo -n /usr/local/libexec/hepta-runtime-jobctl` | Original `python_json_command("python3", bound_remote_code(READ_CODE))` |
| Absolute deadline | Original monotonic sample plus 20 seconds; non-checked `Instant` addition | Original monotonic sample plus 15 seconds; checked addition |
| Caller limit | Default 16384, otherwise the caller's complete u64 value | Default 65536, then the original minimum with 16384 |
| Standard input | Original compact Serde JSON followed by one LF | Original compact Serde JSON, without LF |
| Nonzero process exit | `job capability failed: ` followed by the complete lossy stderr, without trimming | Original target, exit-code, trimmed stdout and trimmed stderr diagnostic |
| Invalid successful JSON | Bare original Serde error | Original target/error/output context from `decode_remote_json` |
| Successful Value | Original Value serialization | Original Value serialization |

The HIA operation captures the monotonic time once, before wire encoding and
command materialization. The same u128 deadline reaches the original direct
actor. No synthetic await is inserted between those actions. Only the same
pending actor future may expose WAIT. Completed child output is retained
before parent acknowledgement; output growth can redeliver bytes without
resampling the clock, borrowing the environment again, or submitting SSH
again.

System deadline overflow corresponds to the original `Instant` addition
panic and is represented by a private FAULT. Python checked-add overflow
returns the original runtime error text. A physical clock syscall failure
uses the original clock frame and the same private fault boundary.

## Private ABI and capability ownership

`hia_legacy_read_images` contains seven actual admitted HIA entry pointers in
this exact order:

| Index | Image |
|---:|---|
| 0 | `public_process_observation_legacy_read_owner_v1` |
| 1 | Original `public_process_observation_legacy_wire_v1` |
| 2 | `public_process_observation_legacy_read_materialize_v1` |
| 3 | Original `public_process_observation_direct_command_v1` |
| 4 | Original `public_read_transport_result` |
| 5 | Original `serde_json_span` |
| 6 | Original `serde_error` |

The constructor is
`runtime_observation_legacy_read_new_native(images, same_actual_read_hub)`.
The hub is a private process-startup capability. Public input cannot choose a
program, argv, environment pointer, image pointer, descriptor, or another hub.
This owner has no release-cache dependency. Images and the actual read hub
remain alive until every request borrowing them is freed.

The normal start, poll, result, trace, drop, reset and free functions use the
`runtime_observation_legacy_read_*_native` namespace. A successful logical
return is 32; its full result is `PJOOR001`, status, reserved zero, payload
length, and payload. Status 0 is a Value, status 1 a runtime error, and status
3 a detached/cancelled observation. All header words are little-endian u64.
Borrowed result views expire at reset/free. Drop releases the caller's actor
request; it does not claim that the shared actor has joined or reaped a child.
If actor cleanup fails, ownership remains retained for an explicit retry.

The carrier allocates an 8192-byte private request and six dynamically sized
maps. Each data map has actual inaccessible pages on both sides. There is no
libc call, TLS reference, static mutable storage, extra actor, or environment
cache in its production object. Its only undefined symbols are the original
monotonic sampler and the five actual direct actor/environment operations.
All HIA return values are checked as complete 64-bit values before use.

The carrier is derived from the complete 27860-byte original
`observation_native_operation_bridge.S`, SHA256
`9a02532ed52c491009e2ce0dc1c20098570aca55334c1fc7c0d8204fe6cdd7de`.
The inverse restores that entire file. The new 25733-byte carrier has SHA256
`f6fb259b4e2023e2c1002653f0b7de84b7a59891e604351f0ce0020917af693c`.
The original clock function is shared, rather than defining a second
production clock implementation. The two test clock selections retain its
complete original body; the controlled one changes only its existing test
syscall hook.

The owner has 42 functions, 638 blocks and 2583 operations; the materializer
has 24 functions, 78 blocks and 4467 operations. The original hard limits of
128 functions, 1536 blocks and 8192 operations are unchanged. The new native
owner and materializer images were produced by the original complete 6056
service compiler admission and its original cold readback.

## Qualification and its scope

The gate executes 146 complete original Rust direct-read cases and the same
146 cases through the actual seven-image HIA continuation and new assembled
carrier. It also executes 84 private HIA frame/continuation controls, 22
carrier capability/lifecycle controls, seven real-clock controls, and all 21
unmodified direct-read fixtures selected from the original legacy-wire
fixture generator.

The main cases include absent/null/zero/exact/unclamped u64 limits, complete
offsets, escaped and Unicode fields, the original optional digest behavior,
both execution modes, root trimming, large delivery growth, ordinary and
signal exits, untrimmed invalid UTF-8 stderr, float-roundtrip boundaries,
RawValue keys, invalid UTF-8 JSON, recursion depths 127/128/129, and deadlines
whose nanosecond representation crosses u64 or the original signed-seconds
limit. Carrier controls exercise all seven images' nonzero high return
words, same-request WAIT, drop, retained cleanup failures and explicit retry,
missing images, and a foreign hub magic.

Every full-owner request is constructed by the actual original record,
typed-parameter and binding HIA images. The 21 leaf fixtures also include
inputs deliberately outside full local record binding, such as a very long
job name; those cases qualify the unchanged encoding leaf only. Pooled and
status fixtures are outside this read component's scope.

The original oracle executes the complete unchanged `read_job` body and its
complete original direct SSH methods. The only method-text change replaces
the clock dependency with a controlled clock using the complete fixed Rust
1.95 `Timespec::checked_add_duration` and `Instant::add` bodies. That change
has a full textual inverse. The named test endpoints supply already-admitted
record/config inputs, capture the physical SSH command rather than spawning
it, and retain the pre-audit Value through an identity audit endpoint.
Consequently this evidence does not qualify actual SSH, public record lookup,
completion audit, final public routing, or installed process startup.

Rust 1.95 commit
`59807616e1fa2540724bfbac14d7976d7e4a3860` is bound by executable and library
bytes. Ordinary Cargo metadata and build commands derive a small package
from the original lock and resolved feature graph. In particular the actual
Serde JSON 1.0.151 feature set is `alloc`, `default`, `float_roundtrip`,
`raw_value`, and `std`. Cargo's actual executable artifact, verbose compiler
commands, full dependency sources, manifests, lock, tools, configuration,
stdin/stdout/stderr, HIA manifests, images and the loaded RX bytes are bound
and reread at completion. Comparisons are actual executions, not declarations
of equality or only hash comparisons.

The first qualification and the separate final qualification are both
retained. The final test interface permits a separate `--carrier-source`
directory so normal repository paths work without flattening production and
test sources. This changes no production HIA, ASM, original expectation or
test budget. The final gate completed in about 5.05 seconds; ordinary Rust
construction separately completed in about 16.92 seconds, and normal HIA
construction in about 11.11 seconds. The immutable publication metadata binds
their exact reports and authoritative successful terminal receipts. These
component results are not whole Runtime or cloud CI qualification.

## Normal reproduction from a complete source union

Use the complete source union containing the original compiler support,
the earlier status-helper support, and `status_owner_original.py`; the latter
supplies the complete normal Rust construction function, with a whole inverse
for this package's names and source files. Set `R` to that Runtime source,
`H` to the normally admitted complete compiler tree, `COLD` to its actual
original cold receipt, `STD` to the fixed 1.95 standard-library source, and
`PY` to the normal admitted interpreter. Use a fresh owned `OUT` and a normal
exclusive `TMPDIR` on the host.

```sh
P="$R/authoring/public_process_v1"
T="$R/tests/hia_native/public_process_observation"

"$PY" -I -B "$P/author_observation_legacy_read_owner.py" \
  --runtime "$R" --hepta "$H" --rust-std "$STD" --output "$OUT/authored"

"$PY" -I -B "$T/build_observation_legacy_read_owner.py" \
  --runtime "$R" --hepta "$H" --cold "$COLD" --rust-std "$STD" \
  --source "$P" --authored "$OUT/authored" \
  --support "$T/status_helpers_native_support.py" --output "$OUT/native"

"$PY" -I -B "$T/build_legacy_read_original.py" \
  --runtime "$R" --rust-std "$STD" --source "$T" \
  --support "$T/status_helpers_native_support.py" \
  --original-build-support "$T/status_owner_original.py" --output "$OUT/original"

"$PY" -I -B "$T/qualify_observation_legacy_read.py" \
  --runtime "$R" --hepta "$H" --cold "$COLD" --build "$OUT/native" \
  --original "$OUT/original" --source "$T" --carrier-source "$P" \
  --support "$T/status_helpers_native_support.py" --output "$OUT/qualification"
```

Each output must be new. Preserve failures and start a separately named run
after a correction. Production integration must supply the actual shared
read hub and keep its existing retained actor lifecycle. The qualification C
endpoint and controlled clock are test-only and must not enter the production
public prefix.
