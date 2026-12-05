# Record-first Process status/wait composition

This package preserves the complete Q001/Q002 Process start programs and adds
the Q003 local-record phase and the Q004 captured-record observation frame.
The actual installed qualification stops before dispatching Q004. It does not
claim that public process_status/process_wait, the second observation controller,
or the shared outer pump has been qualified.

## Native routes and frames

Gateway109 uses the unchanged 112-byte HPRGAC01 owned action at workspace256.
Local targets remain 0→111, 1→112, 2→110, 3→11, 4→113, 5→114. The typed
successor HPRPPQ03 retains the whole original from_value errors and the original
job id predicate, wait default10 and clamp30.

The actual first-stage sequence is typed parameters; invalid id; complete
query17; raw state query6; Q003 local read; record.host query4; complete typed
Host projection113; known-Value compact formatter114; Q004. Query17 is validated
at its complete extent80+raw length. Opaque parent lock tokens at56/64 are
distinct and nonzero, without a fabricated Linux FD range restriction.

Q003/Q004 retain the complete 80-byte HPRWQ001 request contract and all its
capability, environment, length and source identity rules. Their only mode
selection is 3/4 respectively. Words are little-endian u64:
magic; version1; profile_length; canonical_Host_length; canonical_capabilities_length;
raw_state_path_length; owner_token; legacy_token; 1; 0.
The payload is profile + canonical Host + capabilities + raw state path.

Q003 uses HPRLQ001 + decoded_id_length + decoded id and Host "{}".
Its native controller returns HPRBR001/header32 kind2 with payload
HPRRF001/header64 + complete captured raw JobRecord + decoded record.host.
The inner lengths are at8 and16; all other inner header words are zero.
The outer length is at16 and its reserved word24 is zero.

Q004 profile has header56 HPRORQ01:
raw_record_length@8, requested_host_length@16, requested_id_length@24,
wait_seconds@32, method2_or4@40, reserved_zero@48;
then the same complete raw record, decoded requested host and decoded id.
The second controller must bind the complete same captured record; it must not
re-read a path after the first result has been delivered.

## Source preservation and memory

Every predecessor HIA function remains reconstructible exactly. The whole old
entry is cloned and only the new root routes status/wait into the successor.
The old Process allocator accepts only regions0..6; a whole-function clone
changes its one region bound from6 to7. Only the new complete record copy uses
that clone. Region7 metadata occupies the already allocated table row736.
The original byte capacities, overflow checks, allocation policy and source
programs remain unchanged.

Both old native hub and slot bridge accepted only HPRBR001 kind0/1. The new
mechanical successors admit kind2 only when the existing owned immutable input
is at least80 bytes and has exact HPRWQ003 magic. Every old result, extent,
reserved word, request tuple, reset, quarantine and cell check is retained.
The whole old hub and bridge have explicit inverse proofs. No kind2 result
is passed to an SDK text-result constructor.

## Lifecycle and shared-pump integration

110 still requires future+432==0 before publishing its response. An active or
unreset terminal future cannot be unbound. A first response must be copied into
109-owned region7, its delivery borrow returned, and the terminal future reset
before a second start. Each start revalidates the same installed control and
opaque token pair. The shared current 98..108 pump does not already establish
this sequence. A dedicated110 borrow/handoff successor and an actual two-start
pending/EOF qualification remain required; this package does not relax432.

## Reproducible production construction

author_public_observation_route.py derives the HIA frames, HIA gateway, bridge
and normal build drivers from their complete pinned predecessors.
author_observation_hub.py derives the narrow kind2 hub with its exact inverse.
build_public_process_observation.py normally compiles the HIA members, captures
the full19-role bank and uses the original HIA static linker and ELF loader.
The normal component is an actual ELF. The assembler and qualification shared
library are authoring/observation tools, not substitutes for the HIA-produced ELF.
Python and Rust are not used by this component during production execution.

## Actual qualification and limits

The complete old frame suite ran on all four exact request tags:300 controls.
The actual installed graph then passed802 full SDK result/error comparisons,
29 actual local-record operations and7,180 graph requests. Five valid cases
reached the exact Q004 frontier with full record identity, requested-host
distinction, default10/clamp30 and canonical full Host equality. The first
record's parent locks remained held until actual EOF and were released then.

The first two candidate failures are retained: old kind2 rejection, then old
seven-region allocator rejection. The successful run fixes the actual causes;
it does not remove cases, change a source budget, synthesize a successful
observation, or replay an old remote job. None/Some/macOS/full remote observation,
polling, completion audit and the final public frontend remain independent
unfinished domains.
