# Runtime source-capture audit repairs — 2026-12-09

The input is the exact current native continuation
`6723b0868ae3c8d0a684786b97cc38301e4274c0`. Four public construction readers
could block on a writerless FIFO substituted between lstat and opening the
source. The correction uses non-following, non-blocking descriptor capture,
identity checks before and after reading, and the original size plus one as
the read bound. It does not claim a hard timeout for stalled regular-file
kernel I/O or protection against every hostile filesystem.

Normal source regeneration also omitted 28 already-bound inputs: the previous
manifest listed 2,609 while its producer reproduced 2,581. The correction
retains every old path and exact digest, adds the three repair inputs, and
uses the existing producer to obtain 2,612 entries. No original qualification
identity is rewritten.

The six new controls and eight original external author controls pass.
Independent review confirms twelve late-mutation refusals without descriptor
leaks, the complete source domain, exact original Git bytes, and reversible
relations. The original current-suite run remains recorded as 89 passes and
one missing-prepare import error. Restoring that separate provenance-bound
input and its dependencies continues in a subsequent change. This commit does
not omit the failed test or declare the whole runtime qualified.

Logs ending in `.gz` retain their original bytes; `evidence.json` records both
compressed and uncompressed identities. Full cold construction, native public
MCP qualification, installation and activation remain separate gates. The
source-level repair is documented in
[hia-source-capture-20261209.md](../../../hia/docs/hia-source-capture-20261209.md).
