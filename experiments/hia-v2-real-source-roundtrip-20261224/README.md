# Actual v2 authoring syntax on a real optimized HIA module

The exact #676 weighted JSON source is converted using only existing
documented v2 conveniences, with no grammar changes. Compact v2 uses
5,513 bytes rather than 6,188 canonical v1 bytes (10.9% reduction).
A second actual Unicode-comment CRLF fixture (5,792 bytes) is stored as
base64 data to retain its original CRLF bytes without Git normalization.

For both, stock public v2 parsing and canonicalization yield exact
same canonical Core and v1 bytes. All 583 structural source-map nodes
per variant have actual source/canonical byte spans and codepoint line
columns independently checked (including 9 expanded formal definitions
and 48 shorthand attributes). Both actual x64 and AArch64 emitted objects
match the canonical v1 objects byte-for-byte. The fresh v2-derived x64
linked object then executes 512 actual valid-input calls versus an
independent scalar byte oracle. AArch64 objects are not executed here.

Actual original grammar refusals: v1 header with v2 shorthand, and
non-entry (*) parameter copying. This is source usability evidence:
public v2 still canonicalizes to v1 before original B3 selfhost, does
not represent a new independent native v2 parser qualification, and
does not change any public resource/foreign export contract.

Replay from Runtime root with exact Hepta source:

    python -B experiments/hia-v2-real-source-roundtrip-20261224/verify_v2_real_source.py HEPTA experiments/hia-json-string-size-weighted-mask-candidate-20261224/json_string_size_weighted.hepta experiments/hia-v2-real-source-roundtrip-20261224/json_string_size_weighted_v2.hepta experiments/hia-v2-real-source-roundtrip-20261224/json_string_size_weighted_v2_crlf.b64 NEW_OUTPUT_DIR
