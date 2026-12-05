# REA profiles with the native_jobs configuration schema

The current public REA profiles value contains a complete copy of the old
configuration identity validator. Merely replacing the installed configuration
parser, validator and serializer leaves this consumer checking a 19-field host
against the new 20-field arena.

This author first reproduces the exact current325 REA HIA source and composition
with the original, pinned REA author. It then pairs that same author and generated
projection with the qualified native_jobs identity source. The old nine REA
projection functions, profile field order, profile hashing and sorted public
object keys remain unchanged modulo function relocation.

The native_jobs identity extends the host structure at physical field 20 and
preserves the previous nineteen field offsets. Its added schema functions and
three serializer traversal edits are imported completely. Both the original
serializer and its append-only REA copy receive the same admitted traversal
changes. The author proves a complete inverse back to the old identity, a
complete inverse back to the old REA value, and a complete forward reconstruction
of the paired REA value. The entire original author is also recovered from each
small source adapter by an exact inverse.

`INPUTS.json` pins the original current325 source and manifest, the new identity
and composition, and the existing D6056 source admission. Authoring modules run
from captured source bytes. The original author adapters only inject checked
arguments/support and choose the paired identity filenames. Existing files are
never edited.

Use `author.py --runtime CURRENT325_SOURCE --native-jobs NATIVE_JOBS_AUTHORED
--hepta D6056_SOURCE --compiler-admission CAPTURED_ADMISSION --manifest
CURRENT325_MANIFEST --source-reader PINNED_CATALOG_AUTHOR --output NEW_DIRECTORY`.
The output includes the baseline reproduction, paired reproduction, and the
final `authored/` source and proof.

This closes a source composition gap. It does not itself replay the original
Rust semantic oracle, compile a native image, qualify the full installed owner
lifecycle, or enable a public route. Those states remain false in the proof.
