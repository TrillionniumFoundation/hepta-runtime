# Native Host audit append

The native Host event owner implements all five audit events used by the complete original Host signal and privileged-action handlers. It extends the existing native append owner. The original single-operation entry, namespace policy, clock effect, filesystem error behavior, descriptor custody, and mechanical syscall boundary remain available byte for byte through an exact source inverse.

## Public scope

This package qualifies the audit component only. Host public module 108 still needs the complete command, SSH, helper, privileged ledger, completion, and lifetime integration. No public handler or legacy implementation may be retired on the strength of this component report.

## Private input

The input has an 80-byte little-endian header followed by state-root, host, subject, and result bytes. The state-root comes from the installed configuration.

| Offset | Value |
| --- | --- |
| 0 | HHAUQ001 |
| 8 | Version 1 |
| 16, 24, 32 | State-root, host, subject byte lengths |
| 40 | Event kind 1 through 5 |
| 48 | Kind-specific flags |
| 56 | Kind-specific numeric value |
| 64 | Result byte length |
| 72 | Zero |

Kinds 1 through 5 are host_signal_requested, host_signal_result, privileged_action_requested, privileged_action, and privileged_action_reused. The source author names every literal and retains the complete original begin-request function before the reversible 64-to-80-byte private-header adaptation.

Signal intent carries sudo and expected-identity presence flags and a signal from 0 through 64. Signal result carries the complete retained result string and outcome-unknown flag. Privileged intent and reuse have fixed original outcome objects. Privileged result preserves absent exit code and absent timeout separately from zero and false. Its caller-derived signed exit-code representation is preserved by explicit two's-complement encoding.

The only successful append acknowledgement is the complete empty HRCFGM01 success frame. Audit append failure remains a complete original error. Native admission or lifetime failure revokes publication readiness, closes owned handles, poisons that private context, and requires its destruction. The next request cannot silently reuse that context.

## Construction and actual comparisons

The fixed d3e2c90173cf733e42b299d0c4274df4b593a12f compiler built 83 functions, 621 blocks and 7,191 operations within the unchanged budgets. The normal author recovers the complete original 203,169-byte HIA source, clones the three replaced function ASTs exactly, and leaves every other original AST unchanged.

The component passed:

- The complete original append filesystem suite: 33 cases under each of ordinary, deny-inotify, deny-fdatasync, deny-fsync, and deny-audit-write.
- The same complete 33-case filesystem suite under each of those five profiles using the actual Host signal-intent input.
- 1,446 complete five-event comparisons against the original Rust append and namespace implementation. Whole event bytes, filesystem contents, ownership, modes and link counts were compared. Only actual timestamps were aligned after checking their invocation intervals.
- 124 malformed private frames, each using an independent original context, plus 124 attempts to reuse the resulting poisoned context.
- Wide payloads across 1 MiB and the original 8 MiB minus 4,096 result boundary, and host, subject and result fields larger than 16 MiB. The private audit layer adds no smaller semantic input limit.
- Complete descriptor cleanup: the observer's descriptor count was 5 before and 5 after.

The ordinary filesystem runs observed real fdatasync/fsync syscalls. The restrictive profiles retained the original kernel-denial fixture and its complete source. The mechanical pump and its five fixed HIA child capabilities import no runtime library.

Qualification evidence is external to production sources. The first long temporary-directory run failed before the AF_UNIX case could execute; it was rerun with a short private temporary directory without modifying the case or deadline. Two later observer failures used the wrong original refusal constant and then attempted to reuse the original poisoned context. Both complete failed corpora and source inverses are retained. The production HIA and assembly did not change to make those observers pass.
