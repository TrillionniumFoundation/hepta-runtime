# Fixed system program resolution

This component moves `fixed_system_resolution` and
`PinnedSystemProgram::verify_resolution` from the complete original
`ssh_observation_profile.rs` into HIA. It admits only the two original
entries: Shell (`/bin/sh`) and Refusal (`/usr/bin/false`). Arbitrary
profile-supplied paths do not select this resolver.

## Ownership and preserved behavior

The HIA owner controls the original bounded descriptor walk, the 64 iterations,
the eight-alias limit, and the 4096-byte alias target limit. Every directory is
checked from fresh descriptor metadata. Alias identity includes the complete
ten-word stamp, fresh metadata from both the original and reopened descriptors,
and the complete link target. The final resolution compares directory identity
using only the original directory fields and aliases using their full stamps.

The original Unix `Path` component equality is retained. Repeated separators
and interior current-directory components can compare equal; parent components
are not lexically collapsed. Relative aliases, absolute aliases, root escape,
the exact descriptor walk after a parent component, and both original bounds
remain HIA decisions. The original error strings and first-error ordering are
preserved.

The C carrier performs only the effect requested by the HIA continuation,
owns the actual descriptors and guarded buffers, and returns actual syscall
results. It does not walk paths, choose a fallback, compare stamps, or accept a
resolution. Descriptor tokens are not caller-provided descriptors. Every
terminal result and every rejected carrier protocol closes all actual handles.
Input bytes, continuation identity, immutable effect words, sequence and complete
64-bit native return values are checked before accepting the next effect.

Descriptor metadata uses the separately authored HIA `statx_metadata` owner,
including the original Rust metadata fallback and availability decisions.
The `statx_availability_carrier.c` translation unit is linked exactly once into
the common library. Both production and observed resolver carriers borrow that
same process-lifetime atomic capability. The metadata source and composition
must exactly match their separately frozen dependency package; this component
does not silently supply a private cache or reset the shared state.

## ABI and construction

The request is `HPOSQ001`, followed by the selected entry, complete optional
prior-resolution length, a reserved zero word, and the prior `HPOSR001`
response when verification is requested. A zero prior length is the legal
initial resolution request. The bounded output is either a complete resolution
or the original error. Directory and alias records contain a complete stamp and
the complete path and link bytes.

`author_pool_system_resolution.py` captures the original owner, imported HIA
primitives, policy, error renderer and metadata source. Source production checks
the complete inverse and records all source identities. Python participates in
source authoring and qualification only. `build_pool_system_resolution.py`
uses the unchanged admitted `CurrentServiceCompiler`, a clean fixed compiler
source checkout and the complete physical 60-phase cold evidence. It compiles
the resolver, metadata, policy and error renderer as real native images, rechecks
all admitted inputs, and constructs both carriers against one common metadata
library.

## Qualification and limits

The observer compiles the complete unchanged original Rust profile file and
appends a test bridge. It does not replace the original resolver or verification
methods with a model. Ordinary cases use actual system calls. Scripted cases
substitute only explicit `openat` and `readlinkat` responses while retaining
real descriptor objects and real `File::metadata`. Original and native effect
ordering, complete values, and error text are compared.

The recorded successful gate contains 44 actual-system observations and
28 scripted observations, for 72 independent original Rust comparisons.
There are 76 native carrier requests including four carrier/subcall controls,
and 14 framing/carrier control records; these overlapping measures are not
added together. The controls retain the legal empty-prior GROW response,
malformed-input rejection, short-output behavior, full-width return rejection,
changed acknowledgement rejection, unchanged caller buffers and actual
descriptor release.

Two earlier qualification attempts are retained. The first test fixture assumed
the public `/usr/bin/false` name was a regular inode; on the qualification host
it is an alias, so the unchanged original correctly requested another effect
and exhausted that fixture. The corrected fixture selects the actual terminal
regular descriptor with `realpath` and `lstat`, preserving all alias controls.
The second test fixture mislabeled the legal empty prior as malformed. That
same input is now checked as a GROW positive control. Neither correction
changes the original Rust functions, the HIA source or the carrier.

This is a component qualification. It does not qualify
`PinnedSystemProgram::load`, the subsequent full file hash, complete Profile
configuration or agent identity, pool startup, public pool routing, or complete
allocation-failure liveness. The generic metadata owner's broader qualification
is a separate dependency gate. The published policy, file and validation
components remain separate owners until the complete Profile composition
connects their actual capabilities.
