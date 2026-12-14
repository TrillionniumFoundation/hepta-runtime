# Original post-fork failure custody

This is an unqualified source candidate extending the fixed accepted-spawn
failure owner. It does not change the public tool registration, activate a
service, replace the complete Runtime, or qualify complete master async.

## Concrete source defect and scope

The original `owner_spawn.S` confirms `wait4` after a child reports a pre-exec
error. It closes the original descriptors and clears the child's PID,
capability and group, while retaining its owner, confirmed-wait bit, status and
errno. The preceding accepted-spawn custody receiver admits only the different
pre-fork domain, in which no child existed and those retained child words are
zero. A failed post-fork attempt with an unknown entry or changed mode in its
private root therefore lacks a corresponding retained-root proof.

This extension copies the actual wait return and the complete original child
object before that same original cleanup clears identity. HIA validates the
post-fork domain separately. The original wait, descriptor-close and child
cleanup instructions remain in place; no new signal, retry, reap or replacement
child policy is introduced. The preceding pre-fork helper remains unchanged.

## Exact predecessor

The candidate is based on Runtime commit
`83bbae96b38394a494c72137a4ac44def2c2181e`, whose HIA source root is `hia/`.
The previous complete `qualify_spawn_error.py` remains 9,512 bytes with SHA-256
`6e769059ea0f35b516d6ac89fb5e25cd63ffca6e726e507a53f851850ed393aa`.
The complete previous `read_spawn_error.py` remains 21,654 bytes with SHA-256
`814fc0547a32e2fa50c7e759c88193c6a306bad253d37338da241371c48a552d`.
The complete original `owner_spawn.S` remains 8,691 bytes with SHA-256
`8f623bfd62b6a2dc64f6c8fa526fff38a6cd463a42e9f88bde19aa0131d7adad`.

Each new author first checks its entire fixed predecessor. Every transformation
records its complete before/after text and reverses to the original bytes.
The three original generated case programs retain their complete bytes.
The result reader retains the original root, parent, accepted-ticket,
clear-TID join and complete-buffer replay checks through explicit reversible
extent changes. These source relations do not supply native PASS evidence.

## Private witness layout

The complete prior 143,104-byte custody request is retained. A new 160-byte
record is appended at offset 143,104, producing a 143,264-byte input. The
147,456-byte workspace and 256-byte output capacities remain unchanged.
The corresponding complete journal record is 582,080 bytes.

| New record offset | Meaning |
| --- | --- |
| 0 | `HSPFW001` |
| 8 | Version 1 |
| 16 | Actual successful original `wait4` return |
| 24 | Complete original child extent, 96 bytes |
| 32 | Original admitted worker ticket |
| 40 | Original parent address |
| 48 | Original worker address |
| 56 | Original effects address |
| 64–159 | Entire original child object after wait confirmation, before descriptor cleanup |

The original PID, wait return and confirmed group must agree. The original
child capability must identify the same effects object's existing child slot.
The owner, accepted ticket and complete accepted parent acknowledgement remain
bound. The original wait status must be the boundary's failure exit status,
and the errno must equal the actual failed spawn acknowledgement. Every word
of the terminal child must equal the original recorded child under precisely
the original identity-clear and descriptor-close changes.

The new native witness occupies effects bytes 1,048,032 through 1,048,191.
The complete prior 384-byte accepted parent witness remains at 1,048,192
through 1,048,575. Both fit the unchanged 1 MiB effects object and remain
disjoint from its preceding members. The copy publishes its magic only after
all original bytes have been copied. Successful spawn and pre-fork paths must
leave the new witness zero.

These are private owner receipts. They are not caller-selected PIDs, public
request fields, or permission to signal a process.

## Complete qualification entry point

`qualify_postfork.py` retains the original command-line inputs and exact
current-source compiler checks. It first calls the complete unchanged
`qualify_spawn_error.py`, including every earlier root, worker, parent,
effect, custody and prequeue obligation. A historical report cannot satisfy
this same-run requirement.

The successor constructs a tenth freshly compiled current HIA image and then
runs all four case programs against its actual receiver:

| Domain | Cases | Source relationship |
| --- | ---: | --- |
| Original actual SSH lifecycle | 12 | Complete original generated program unchanged |
| Original prequeue domain | 32 | Complete original generated program unchanged |
| Original accepted pre-fork failures | 9 | Complete original generated program unchanged |
| Additional post-fork failures | 9 | Three actual exec errors, each with three original root outcomes |

The new private fixtures select `ENOENT`, `ENOEXEC` and `EACCES` for the
forked child's actual `execve`, each with a removable root, unknown root entry
or changed root mode. The fixture is an explicit kernel-error control; it
does not manufacture an acknowledgement, successful wait or HIA result.
Its process-local filter is part of the deferred native test, and has not
been executed for this successor candidate.

The independent reader binds all new bytes to the real accepted parent
journal, native child, worker ticket, terminal copies and kernel trace. It
requires the actual fork, failed exec, confirmed original wait, original pipe
closure and clear-TID join. All preceding refusal controls remain present.
Additional controls reject invalid or foreign wait records, changed retained
workspace, and eight counterfactual kernel observations per new case. An
ordinary trace must pass before those counterfactual observations are tested;
the latter do not count as additional native executions.

The original **300-second outer gate** still applies to the entire invocation,
including the complete preceding qualification. The successor does not reset
that clock. It additionally rejects a late PASS internally. The invocation
must retain the original external process supervisor and its cleanup rules.
All original inner limits remain in the exact preceding programs, including
the private case worker's 110-second limit, the original 8-second close limit,
the native fixture's 12-second limit and the 3-second cleanup deadline. No
timeout option is added or enlarged.

The compiler selection remains the original d5e tuple:

- Commit: `d5e29598a4834e65e283099c20b3cfb6cb69c0e2`.
- Tree: `c676011df0d5e6edf312fffcc1f7d4927582d47e`.
- Source profile: `native/current_hia_compiler_d5e29598.json`.

The current compiler's full original admission must verify the actual clean
Runtime and compiler trees, physical source modes and bytes, cold report and
image identities. The runtime, independent qualifier author, and compiler
identities remain separate. Source admission adds these thirteen private
inputs to `native/runtime_mcp_sources.json`; it leaves all 2,581 original
source records, all public registration and all existing qualification fields
unchanged. A partial source extraction is not a valid execution checkout.

## Present validation status

Only offline authoring, complete source relations and static checks have been
performed for this successor. The new HIA source is within the unchanged
module and function budgets. Replaying the preceding source author with the
same authoring tools reproduced its original HIA bytes exactly.

The following remain **not run** for this candidate: current compiler
admission, actual native construction, the complete original 300-second gate,
the 53 original case reruns, the nine additional native cases, native refusal
replay, current source-registration CI, and complete public integration.
No current-product, whole-Runtime, production, or old-stack-removal
qualification follows from this source candidate. The original implementation
and its existing qualification records remain unchanged.
