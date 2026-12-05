# Native first-PATH fork capture

This explicit HIA successor fixes an observed difference in raw inherited
environments containing repeated PATH entries. Python initializes os.environ
from the first occurrence; the retained predecessor chose the last. Actual
original cmd/run observation showed the predecessor failing ENOENT when the
first PATH contained the requested helper and the last did not.

The successor keeps every raw environment byte and its position. Both the
lookup and exec-candidate construction use only the first PATH entry.
Missing PATH retains the original /bin:/usr/bin default. Bare environment entries,
empty entries, non-UTF-8 bytes and all duplicate entries remain in the vector
passed to the actual child. No Python policy runs in the production component.

## Exact inherited behavior

The 52 complete predecessor functions are retained with full AST and
call-relocation inverses. Only the calls to path_source and copy_vector are
redirected to the new HIA functions. The header, parent state machine,
child FD actions, original binary64 timeout calculations, buffered reads and
writes, signal restoration, result ownership and carrier are unchanged.

The source contains 55 functions, 1001 blocks and 3897 operations. It compiles
under the original strict D3 compiler and batch-plan.v1 limits. The full normal
builder regenerates the retained 23 modules and this successor, verifies all
author outputs and source identities, and emits a fixed nineteen-role table.

## Qualification

The retained full 624-case FD gate, 1588-case timing gate, 74-case physical gate,
146 malformed request controls and 102 actual process-local kernel cases run
against the successor. The actual raw-environment gate launches an independent
original Python process using exactly the same complete environment vector,
then compares unchanged subprocess.run with the native capture. It covers both
UTF-8 and ASCII startup profiles, first/last/empty/missing/non-UTF-8/repeated PATH,
full raw argv, duplicate non-PATH values and full missing-name boundaries.
Complete input, output and workspace buffers and actual original results are
retained, along with the predecessor counterexample.

The separate helper composition gate compares the complete original cmd/run
objects using this capture component. Neither gate changes the original timeout
values or reduces any inherited case or width.

## Remaining whole-stack boundary

Parent Popen constructor failure close ordering and nonblocking orphan lifetime
still require their own successor. The absolute-argv posix_spawn fault domain,
complete arbitrary startup codec conversion and public Host integration are
separate, unresolved requirements. This component does not activate a public
route and does not declare the whole rewrite complete.

Build with authoring/host_inspection/build_python_fork_capture_native.py,
using --runtime, --hepta and a fresh --output. Run the actual environment gate
with tests/hia_native/host_python_fork_capture_native.py and the emitted native
manifest, complete children table and retained production capture library.
