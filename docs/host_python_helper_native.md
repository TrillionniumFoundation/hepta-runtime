# Native original command helpers and fixed child carrier

The HIA command helper composes the complete original hardware cmd and network
run function behavior using native capture, strict text decoding, JSON, string
quoting and exception modules. Every command and formatting decision is HIA.
The carrier executes fixed admitted child entries, checks complete spans,
preserves pending results, and owns mappings and child contexts.

This component is an internal dependency. Full hardware and network collectors,
startup conversion, constructor failure lifetime and public Host integration
remain separate requirements.

## Command helper ABI

HPCMRQ01/version 1 has a 128-byte header of sixteen little-endian words:
magic, version, kind (1 hardware, 2 network), codec (1 UTF-8, 2 ASCII), argc,
envc, argv bytes, environment bytes, intmaxdigits, explicit JSON parse budget,
explicit JSON encode budget, original CLOEXEC-cache selector, then four zero
words. Complete length-prefixed argv and raw environment vectors follow.
The original fixed helper domain uses ASCII arguments and a bare argv[0].
The child inherits stdin; the helper does not consume or repipe it.

Hardware uses the original integer timeout 8, network the original integer
timeout 10. Binary64 capture timing retains the original conversion while
TimeoutExpired formatting retains the original integer value. Both stdout
and stderr are decoded, in that order, before the network helper attempts
json.loads. Newline translation and strip use the complete original behavior.

Hardware returns the complete sorted exit_code/stderr/stdout object. Network
returns the complete sorted data/exit_code/stderr object; invalid JSON becomes
the entire raw text. Original duplicate-key, integer-limit, nonfinite-number,
negative-zero and surrogate behavior is inherited from the unchanged JSON
module. Exceptions produce the original complete error strings and fields.

HPCMRS01/version 1 has a 32-byte header: magic, version, complete JSON fragment
length and status. Status 0 carries the complete object. Status 2 is the
explicit private dumps-budget failure and has an empty 32-byte result.
This private budget is not a claim that Python's actual C stack boundary is
already reproduced.

The native root is 38 functions / 425 blocks / 2122 operations. It keeps full
inverses for the inherited effect/ACK/child/retry helpers and vector admission.
It uses unchanged strict D3 and batch-plan.v1 limits.

## Explicit fixed carrier

HPCMVC01/version 1 is exactly 256 bytes. Its complete retained descriptor
prefix and all fixed entry positions are unchanged. The carrier retains
HLOMVC01 internally and uses a separate HPCMVC01 scope. The original HLOMVC01
factory continues to refuse the newly admitted pure roles and effect42.

Roles 13..16 are JSON/string, repr, exceptions and codec registry. Pure effect37
continues to refuse roles 17 and 18. New effect42 admits only fixed effectful
glob role 17. It constructs the complete original locale child context,
including the fixed codec role12. Reader role18 remains reachable only through
the original mapping operations 43/44.

The HGRWS002 result is validated in full before strictly growing output or
workspace within the unchanged original buffer limits. The registry's original
minimum workspace is retained. Parent result growth does not rerun an effectful
child. Complete pending request bytes and role identity must remain identical.

All original public symbols, constructors, effects and cleanup behavior remain
present. Source derivation proves a complete inverse to the frozen mapping
carrier. The normal as/ld build accepts no ELF runtime dependency or relocation.

## Complete qualification

The policy gate compares 20,862 complete original cmd/run objects, using the
actual unmodified original functions and Popen text decoding. It executes and
independently replays 345,902 whole three-buffer calls, including all 1,114,112
Unicode code points, all byte and exit-status domains, all Linux C errno values,
raw duplicated environments, 8 MiB boundaries, both 33 MiB streams and expanded
16 MiB NUL strings. Capture observations are scripted only in this policy gate.

A separate actual gate executes both sides' real child processes and compares
858 complete original objects. It includes real fixed 8/10 second timeouts,
inheritance of stdin, retained descendant pipes, actual first-PATH selection,
errors, all exit statuses, large dual streams and roughly 96 MiB expanded JSON.
Every parent FD and its inheritability is checked.

The initial policy test's tail expression compared the same buffer to itself.
That expression was corrected. The supplementary gate reads every original
record, checks all positive output tails against their before-buffers, and
independently replays all 20,862 positive roots with 31 extra output bytes.
It preserves all complete extended input/output/workspace records. The old
tautological expression is not counted as coverage.

The new carrier repeats the original mapping 13 ordinary cases, 6 refusal
controls, 279 factory controls, 513 concurrent mappings and 9 complete native
reader replays. All 8 actual ptrace mapping-failure cases and all seven complete
bundle/audit/locale/service/capture inherited gates are retained.

The complete original glob filesystem gate also runs through the nested child:
156 cases, 76 malformed controls, all patterns/codecs and original wide paths.
A real directory mutation during pending parent growth proves that the retained
child result is delivered without rerunning glob. Subsequent calls observe
the changed directory. Additional controls cover 32 actual pure requests,
30 scope refusals, 33 malformed growth replies, 4 pending-request controls,
292 factory boundaries and both directory observations.

Every original source, failing predecessor and complete qualification record
is retained in evidence. Qualification callbacks and original C/Python oracles
are not production dependencies.

## Normal reconstruction and remaining boundary

Run authoring/host_inspection/build_python_helper_native.py with --runtime,
--hepta and a fresh --output. It normally derives all retained authors,
compiles 33 HIA modules, emits the fixed 25-entry table, and reconstructs the
complete carrier. All source bytes, permissions, inodes and modification times
must remain unchanged during the build.

The current codec domain is explicitly UTF-8/ASCII and Linux C strerror.
Actual arbitrary startup encoders/decoders, full locale file loading, Darwin
execution and the original Python C-stack failure boundary remain unresolved.
Parent Popen constructor close-error precedence and _active nonblocking
orphan lifetime require a further successor. No whole public Host closure or
old-stack deletion is authorized by this component's internal PASS alone.
