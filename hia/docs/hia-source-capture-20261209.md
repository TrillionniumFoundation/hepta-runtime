# Native construction source capture: replacement FIFO refusal

The audited Runtime candidate is
`6723b0868ae3c8d0a684786b97cc38301e4274c0`, under its explicit `hia/` source
root. Four public construction readers checked a path with `lstat`, then
opened it again through `Path.read_bytes`. A regular source replaced by a
writerless FIFO after the check blocked the second open. A metadata check
after that read cannot enforce refusal while the open is blocked.

The affected readers are `public_hia_service_compiler.read_regular`,
`public_hia_service_external.read_regular`, `public_current_member_compiler.read`,
and `public_current_service_helper.read`. The helper-image constructor delegates
to the fourth reader and receives the same correction.

Each reader now opens with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, compares the
opened descriptor with the inspected device, inode, mode, link count, size,
mtime and ctime before reading, and rechecks both the descriptor and path after
capture. Capture stops at the original size plus one byte; growing or truncated
sources cannot become an accepted snapshot. Every opened descriptor is closed
on success or failure. Existing canonical-path, file-mode and single-link
requirements remain intact.

## Evidence and scope

`tests/test_hia_source_capture.py` substitutes an actual FIFO after the first
successful metadata observation. The unmodified four readers all exceeded the
three-second observer deadline. The corrected readers refuse immediately, and
the observer verifies that no descriptor leaked. Other controls cover empty
and binary sources, symbolic and hard links, and growth during capture.

`authoring/source_capture_20261209/RELATION.json` records the exact original and
corrected complete source identities and reversible changes. The unchanged
parts of each source are preserved byte for byte. The helper-image construction
relation retains its original predecessor and original transformations, with
the independent capture changes appended. The current public source relation
and manifest must be regenerated through the existing `bind_sources` producer;
historical native results and `CONTINUATION_INPUTS.json` retain their original
source identities.

The same regeneration exposed an existing source-domain mismatch in the audited
candidate: its current binding lists 2,609 sources, but its producer's public
source relation includes only the inputs needed to reproduce 2,581. The 28
omitted inputs are recent post-fork custody and current-compiler sources. The
correction checks every omitted file against its existing complete byte digest,
registers it in the source relation, and reruns the original producer. The
result retains all 2,609 prior names plus the three new correction files. A
separate control binds the original complete name set and all 28 original
digests; an otherwise successful regeneration cannot silently shrink that set.

These are source-capture controls. They do not qualify the full native compiler,
complete public MCP graph, installation, SSH lifecycle or another operating
system. This correction preserves all native compilation, proof and execution
gates. It does not claim to sandbox a hostile filesystem or bound a regular
file read stalled inside a kernel or network filesystem.

Run the new controls with:

```sh
python -B hia/tests/test_hia_source_capture.py -v
```

The broader original `test_hia_current_*.py` discovery also exposes a separate
pre-existing missing input: `hia/.github/scripts/hia_native_prepare.py` is absent
from the audited candidate but imported by
`hia/tests/test_hia_current_observation_migration.py`. That missing source must
be restored with its original provenance before the complete discovery suite
can pass; omitting the test is not a closure of that blocker.

## Follow-up: the public source producer

The later `a8ebc6347bd58747e3c46fe83c5da9da58ce3ec8` source tuple restores those
omitted preparation inputs. A separate audit of its common public source
producer found the same replacement-FIFO failure in
`hia_native_public_source.checked`. This is a Python source-producer defect;
the native Hepta source and artifact capture implementations have their own
descriptor-based checks and are not covered by this finding.

The producer now captures the original metadata with `lstat`, opens with
`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, and checks the complete original stamp
against `fstat` before and after the bounded read. The final pathname is checked
with `lstat`. Its original path, file-mode, uid and link-count rules remain
intact: this producer accepts a stable hardlink, and refuses a link-count change
during capture. The four earlier construction readers retain their stricter
single-link policy. All original complete source reads and repeated admission
passes remain present, without a source-read cache.

Seven additional controls cover the actual metadata-to-open FIFO replacement,
late growth, same-inode writes with restored mtime, regular and symlink pathname
replacement, new hardlinks, failed reads, descriptor closure, and fresh reads
between invocations. The original six controls and all four earlier reader
source relations remain unchanged. The `public_source_owner` record in
`RELATION.json` reverses the complete producer code correction; its current
`MAP_PIN` is independently derived from the actual final source map to avoid a
recursive digest. The existing producer regenerates the full binding and the
original metadata stage regenerates prepare and README identities.

The original `archive_controls` workflow has one 300-second budget covering
checkout and all its commands. The earlier local result of 70 preparation
assertions passing in 422.637 seconds did not satisfy that budget. Neither this
source-capture correction nor a standalone test count grants the complete job,
native cold, public graph, installed MCP, or production qualification.

## Integration with the current compiler provider

The descriptor repairs changed the source pins consumed by the current fc5e
post-fork provider. Its original source test reproduced two failures and two
errors on the repaired tree, so that tree could not yet enter the native gate.
The provider now composes the complete source-capture inverse before its original
predecessor check and validates the corrected readers against their exact old
source bodies. The current corrected readers remain the executable inputs.

The additional `PROVIDER_RELATION.json` records the reversible provider, test
and documentation changes. The current source graph contains all 2,609 original
names plus four correction inputs. The source-domain control verifies the 25
unchanged recovered inputs and the complete original inverses of the three
updated provider inputs. No original native case, time limit or image authority
changes, and no previous qualification result is transferred to this tree.

## Follow-up: necessary metadata before full source capture

The inherited workflow lives at `hia/.github/workflows/hia-runtime-native.yml`;
it is not a top-level active GitHub Actions workflow. Its complete command list,
including a fresh local checkout, was replayed on Ubuntu 24.04 with the system
Python 3.12.3. The exact source-only candidate
`4b643a9068eca04bbc34a8b6088c6e4f785cbed4` recovered 239 original control inputs
without changing any parent source or pin. The replay failed its original
300-second total budget at 300.010230784 seconds. Five suites completed 57
assertions; preparation was terminated during its original complete source
mutation controls, and the last three commands had not started. Standalone
diagnostics cannot turn that failed whole-job result into a pass.

The public producer now checks necessary file metadata across its original
source domain before running the existing complete capture loops. Missing or
nonregular inputs, a size that disagrees with the original byte pin, and a mode
that disagrees with the original mode pin are refused earlier. These are all
conditions that the unchanged accepting path must satisfy. Stable hardlinks
retain their original policy; the filter introduces no new uid or link-count
rule and does not grant admission from metadata alone.

Every original `checked` call remains in its original order, including the
second complete capture in `bind_sources`, complete byte identities and all
source derivations. The filter stores no source bytes or observations for later
use. Its new controls reconstruct the exact preceding implementation, compare
the entire successful capture-call sequence on one current source tuple, and
require equal complete binding bytes. A private source fixture is also changed
without changing its size, mode, inode or mtime, both before and after the new
metadata pass; the subsequent actual descriptor capture still rejects its
changed bytes. All 13 preceding capture tests and the original preparation
control source remain byte-for-byte unchanged within their existing bodies.

For a stable filesystem the filter only rejects inputs already unable to pass
the original full checks. Concurrent transient metadata can be refused earlier;
this intentionally fails closed and is not a claim of equal filesystem I/O
traces under concurrent mutation. The filter neither provides a filesystem
snapshot nor replaces the descriptor-bound captures. Its exact code changes
and full inverse to the preceding source are recorded under
`metadata_preflight`, while `public_source_owner` retains the complete earlier
capture correction. Source map, binding and preparation identities must be
regenerated by their existing producer before another fixed candidate can be
replayed through the complete original 300-second job. This change alone makes
no performance, native cold, installed MCP or product qualification claim.

## Follow-up: the main-source loading chain

The `9a042852ff48fb647700f5f722293edf68d71ef2` source exposes a separate
main-source chain: `read_relation.read`, preparation's active `regular`,
`compose.reader`, and the generated configuration loader. Six real file-open
cuts cover both the Rust map and reader-code loads. In each original cut,
replacing the actual regular input with a writerless FIFO blocks the open;
post-read metadata or digest checks cannot run while it is blocked.

The main reader now binds its original complete metadata stamp to a no-follow,
nonblocking descriptor, checks that stamp before reading and at the descriptor
and pathname endpoints, reads at most the initial extent plus one byte, and
closes the descriptor on every exit. Its original 0644 policy, canonical names,
stable-hardlink acceptance, repeated capture identity, and terminal full reads
remain. No new uid or single-link rule is introduced.

The composition bootstrap uses the same literal descriptor-reader source that
it embeds in preparation and configuration. Preparation retains the original
`regular` definition for the complete historical inverse, and its main-source
layer explicitly changes the active binding to `_main_capture_regular`.
Preserving an old function body is a recovery obligation; the controls also
assert the new active binding and execute the generated product. Configuration
retains its original 0644 requirement through a local wrapper of that helper.
The fixed map and reader-byte pins, complete original Rust group inverses, and
all original terminal observations remain mandatory.

Controls exercise all six real open cuts, late same-inode writes with restored
mtime, regular and symlink replacement, mode and link-count changes, growth,
failed reads, descriptor closure, and independent fresh reads. Original
configuration and preparation are regenerated through the composition producer
and original metadata stage; the admitted-program relation retains its original
preimage and transformations and appends the new exact configuration change.
The actual HIA configuration-validator bytes remain unchanged. This correction
does not qualify the complete inherited 300-second job, native execution,
installation, all possible source readers, or stalled regular-filesystem I/O.


## Convergence with the separate compiler campaigns

The complete source based on `39e1f996e666b732466a0f33ccd184ec3e6d5bf4`
retains its two compiler selections, all four new 7d source records, original
qualification programs, image and report pins, 53 plus 9 cases, and original
300-second aggregate native limit. Its public source domain remains 2,617.
The 239 restored archive-control inputs are separate physical source inputs;
they do not replace either compiler campaign or acquire native qualification.

The main capture changes are composed before the provider's existing source
inverse. Every one of the six changed main-source members is physically read,
bound, reversed and replayed to its complete previous source. The derived
catalog composition identity must match the current actual composition before
it is restored to that same checked preimage. The exact original 2,609-member
and 2,594-member binding hashes remain the final gates; they are not replaced
with hashes from the new source. All 39e provider and campaign controls remain,
including its complete first source-domain control. The separate preflight and
main-capture controls are appended. No earlier assertion, deadline or native
result qualifies the combined source without its own original gates.


## Registry source capture and immutable instruction matching

The registry construction owner now binds each accepted source to one opened
regular-file descriptor, bounds the read by the original extent plus one byte,
and compares the descriptor and selected pathname again before return. Stable
hardlinks, ordinary modes and the original parent-directory alias policy are
unchanged; this does not introduce a claim of root path confinement or a hard
deadline for arbitrary regular-filesystem I/O.

The limited HIA source selector keeps its four deterministic instruction Match
results only within one selector instance, keyed by the immutable instruction
string. It still decrements the instruction budget before every instruction,
enforces the original recursion limit, and constructs mutable JSON values anew
for each execution. It does not cache file bytes, file metadata, registrations,
or source-admission outcomes. Every original physical read remains required.

The complete registry predecessor, original seven-program admission inverse,
main six-source inverse, and provider's original 2609/2594 binding pins remain
mandatory. The current source-name domain stays 2617. One newly added private
provider control fixture copies the additional registry source required by the
new physical read; its original assertions and six main-source mutations are
unchanged. All inherited archive controls and their original budgets remain.
These changes improve construction code only. They neither qualify the whole
300-second inherited job nor establish generated-machine-code performance.


## Provider descriptors and complete inherited source selection

The current compiler provider's physical input reader now opens with
O_NONBLOCK as well as O_NOFOLLOW, reads at most the originally observed extent
plus one byte through that descriptor, and closes it on all exits. Its original
canonical ordinary-path, single-link and complete seven-field identity checks
remain. No new UID or mode policy is introduced. All original provider cases,
compiler selections, fixed images, and budgets remain unchanged.

All five nested native-workflow checkout lists now include docs, the directory
containing three members of the fixed 2617-source domain. The previous five
lists omitted those members. The projection retains all 45 prior edits and
adds one exact five-occurrence splice; it still restores the entire original
33371-byte historical workflow and its original hard pin. The only YAML change
is those five directory entries. All commands and job limits remain intact.
The workflow is still nested under hia/.github and has not become an active
repository-top-level GitHub Actions workflow.

The earlier two 300-second failures reproduced the original ten commands with
a full-source checkout. They did not reproduce the original sparse-checkout
shape, and remain failures. The corrected current sparse source and complete
job budget require a fresh execution; neither the source repairs nor their
individual assertion controls transfer a passing job or native qualification.
