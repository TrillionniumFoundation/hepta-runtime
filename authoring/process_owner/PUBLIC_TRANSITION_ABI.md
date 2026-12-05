# Public Process recovery controller

This source successor adds the complete public `process_start` recovery
decision to the retained general Process controller. It is an internal
controller component; its publication does not activate public slot 109 or
claim the remaining Process and Shell methods.

## Wire domains

The complete input remains the original `HIAMBI01` admission, twelve sealed
role descriptors and the retained `HIAOWN01/02/03` ownership frame. No caller
may invent a state directory descriptor from the two lock tokens. The
controller still establishes directory authority and verifies both lock
inodes under the supplied state path before any registry effect.

The business frame is `HPRJB001`, 72 bytes followed by seven exact parts.
Words at offsets 8 through 56 are the lengths of canonical arguments, complete
canonical Host, context, capabilities, JSON method name, actual state path and
64-byte catalog digest. Offset 64 is an explicit business mode:

| Mode | Behavior |
| --- | --- |
| 1 | Entire retained checked controller domain, unchanged |
| 2 | Original public start recovery, including permitted retry of the same durable identity |

Only modes 1 and 2 are admitted. The existing published `HPRWQ001` producer
still requests mode 1. A separate versioned public producer must request
mode 2; this package does not silently reinterpret that published request.

The completed stdout is the retained `HPRBR001` 32-byte frame: kind at 8
(0 complete JSON Value, 1 original error text), exact payload length at 16,
zero at 24, followed by the payload. Business errors remain framed results;
infrastructure or custody refusal remains exit 65 without a business result.

## Recovery and ownership

Mode 2 invokes the existing sealed prepare role's full
`HIAJTR01/HIAJTO01` durable transition. It retries only an isolated Linux
system-jobctl record in `pending` or `launch_failed`. The full original
request binding, job identity, configured host and admitted record remain
bound. Unknown launch states are observed without replay.

Before retry, the original `process_start_reconcile_intent` must be durably
appended. Failure returns exactly the original intent-unavailable error and
submits no remote operation. Retry keeps the original PID-owned POSIX lane
through launch and status, including when the ACK changes the record to
`launched`. An already launched record releases the lane before its read-only
status call. The existing global/lane transaction owner supplies this
coordination; no additional shared-cache lock is invented.

The mode-2 Jobctl request retains all original typed fields, including the
distinctions among omitted/None, empty strings and zero, plus exact nice,
CPU, memory, timeout, cwd, environment, stdin and arguments. The nice Option
is read from the complete, already qualified canonical request binding;
arbitrary raw JSON is not reparsed by this helper.

A retry returns the original full launch Value, updated in-memory record,
status and `retried_launch: true`. A failed local record update preserves
the known remote result and the original reconciliation warning. This was
an actual failed qualification before the successor fix: the checked
controller's second physical record load rejected the changed local path.
Public Rust `status_record` takes the already admitted in-memory record
and rechecks the installed Host binding. Mode 2 now keeps that same admitted
record through observation; mode 1 retains its original physical reload.
Parent lock, directory, request and lane custody are unchanged.

Completion uses only the original `process_start_reused` event with the
correct retry bit. Completion audit failure retains the business result and
its original warning. There is no extra fresh-start completion event on a
reconciliation retry.

## Complete source preservation

`author_public_transition.py` binds the entire retained
`bridge_author.py` and makes one reversible in-memory hook insertion.
Every changed module records both the full original F3 inverse and the full
current checked predecessor inverse. Unchanged modules continue to use
their exact original paths and bytes.

| Changed HIA module | Functions | Blocks | Operations |
| --- | ---: | ---: | ---: |
| bootstrap | 19 | 250 | 935 |
| registry | 76 | 1191 | 5676 |
| process | 41 | 378 | 3172 |
| audit | 20 | 256 | 1523 |
| result | 16 | 124 | 1405 |
| compat | 16 | 165 | 1215 |

The normal builder is an explicit reversible successor of the entire
retained controller builder. It keeps strict D3 projection compilation,
the exact F3 native roots for the nineteen-component graph, the original
native packer, all source captures, the 24 packer controls and an independent
comparison of every output ELF byte.

Normal source regeneration:

```text
python authoring/process_owner/author_public_transition.py \
  --runtime RUNTIME --hepta EXACT_F3 --output NEW_SOURCE_DIRECTORY
```

Normal complete construction:

```text
python scripts/build_process_public_transition_controller.py \
  --runtime RUNTIME --hepta EXACT_D3 --bridge-source EXACT_F3 \
  --bootstrap ORIGINAL_F3_NATIVE_ROOTS --native-build D3_BOOTSTRAP \
  --output NEW_BUILD_DIRECTORY
```

## Qualification and remaining scope

The complete unchanged `process_controller_borrowed_native.py` executes
all 16 original ownership controls against the successor and checked
predecessor, reusing the same already terminal remote job. It checks
complete response equality, both original locks, descriptor flags, rejected
replacement locks/directories and no replay.

`process_public_transition_native.py` executes 37 complete business
comparisons against the full original f398 Runtime binary. Only the final
SSH transport is a declared byte-reply fixture; it executes no remote
command. Both sides run actual durable stores, original typed admission,
full request binding, selected HIA helpers and actual audit writes.
The cases include every recovery state, valid and uncertain ACKs, complete
nested results, original null/zero Options, 1 MiB NUL stdin, 256 arguments,
128 environment entries, mandatory-intent refusal, local-record failure,
completion-audit failure and both failures. A real kernel lock probe at
the held status child verifies the retained/released lane alternatives.
The fixture's private filesystem faults are explicitly qualification code.

The evidence does not establish privileged target Jobctl success. The
observed ROG fixed helper and absent administrator policy remain a separate
deployment prerequisite; no global helper, policy, trust or kernel setting
is changed by these tests. NativeJobs None operator installation, macOS
detached execution, original full key filename boundaries, public 109/110
versioned routing and the other Process/Shell methods remain independent
work until their own complete gates pass.
