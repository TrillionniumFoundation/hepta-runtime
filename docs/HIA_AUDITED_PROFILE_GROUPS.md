# Audited native profile groups

The audited workflow runs three independent groups against one exact Runtime
commit and one exact Core commit. Every group repeats the original build,
180-second cold replay, language assertions, Typed installed/Agent controls
and complete-pipeline API/Agent prerequisites. Each job retains its original
60-minute limit. Native compiler, proof, subprocess and cleanup limits are
unchanged.

## Reason for the change

The retained audited run
[51396510135](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/51396510135)
used Runtime `6f5b66fe63ad880f38fa66ff71e668d1c72bef9b` and Core
`b0a7ad3ff2c01f1f68e4b03461c470bca355343b`.
Its complete-pipeline job passed. Native job `158804420434` reached the
60-minute job deadline. Its original report retained 118 successful checks
but still said `STARTED` and lacked the final source check; it does not qualify
the native route.

The complete original native report was 79,073,570 bytes. Its recorded elapsed
time was about 2,475 seconds. The complete call log contained 2,593 events;
completed call durations summed to about 2,304 seconds, with the longest
completed call about 6.01 seconds. These observations justify distributing
independent profile work; they do not establish that an unfinished call could
not have blocked. The original failed run and its limits remain unchanged.

## Dependency groups

| Group | Original optional flags | Required native checks |
| --- | --- | ---: |
| `native-scalar` | assembly v2; native slot status; selfhost object; scalar shared proof and execution; scalar leaf execution | 47 |
| `native-arm64` | hosted ARM objects; object proofs; native owners; Core owners; JSON/Core owners | 91 |
| `complete-pipeline` | The original producer and reviewed-object consumer commands | Original 6 producer and 9 consumer checks |

The two native groups have 15 common checks. Their union contains all 123
checks and all 11 optional flags from the original combined invocation.
Both still run the common identity, replay, rollback and Typed workspace
scenarios. The harness remains exactly
`tests/hia_native_helper_mcp_integration.py`, 524,220 bytes, SHA-256
`88b69351863824405cc2155577afea0ec8e66d9687447915ffcf93a079a7dec9`.

The scalar chain retains object construction before shared construction and
execution, and leaf construction before leaf execution. Slot status and
assembly v2 retain the same common configuration and journal setup. The ARM
chain retains hosted objects before proofs, two-owner, three-owner and
six-owner construction. These ARM stages use their own configurations and
the original cold/source inputs; they do not consume the scalar chain's
object, shared or leaf products. Separate runners isolate SSH and user-systemd
state. This qualifies independent profile runs, not one combined, sequential
native session.

## Admission and evidence

`scripts/hia_audited_group_gate.py` is the single group registry. It emits the
exact argument file used by the original harness, reads each complete original
report, and writes a compact group record only after all selected stages and
checks pass. It requires the original source-before/source-after identities,
the installed catalog, successful cleanup and the unchanged harness bytes.
The complete-pipeline consumer must retain actual execution of
`probe_zero`, `probe_five`, and `probe_eight`, results 37/47/65, the original
five-second limit, held sealed-byte identity and reaped process owners.

The existing `both-original-routes` job ID remains as the aggregate CI gate.
It requires all three jobs, including their full evidence uploads, to succeed.
It then downloads only this workflow run's current attempt group records and
requires exactly one of each group, identical Core/Runtime commits and trees,
the same catalog, all original checks and all original limits. Missing,
duplicate, incomplete, mixed-run or mixed-source records are refused. Retrying
only a failed group cannot borrow another attempt's successful record.

Original reports, source exports, calls, worker records, logs and cleanup
evidence remain in the original large artifacts. Each small group record
contains the size and digest of its complete original reports. Admission adds
no authorization to the runtime itself.

## Validation scope

The offline tests in `tests/test_hia_audited_group_gate.py` exercise admission
and refusal with explicitly synthetic inputs. They also bind all unchanged
original workflow steps and the full original native harness bytes. These
tests do not execute native programs and do not qualify a new source pair.

Native qualification requires the newly published workflow's actual three
successful groups and aggregate record. The original single-sequence run
remains incomplete. Neither an aggregate record nor this orchestration change
establishes whole-Worker HIA execution, production service activation, other
platform installation, cross-boot recovery or general machine correctness.
