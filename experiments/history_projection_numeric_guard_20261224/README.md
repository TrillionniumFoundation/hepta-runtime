# Request history/archive timestamp numeric guard

This is the adjacent source-only safety repair to Runtime #599. The exact
two source blobs were unchanged from #598 to #599. Both original
request_history and request_archive construct a JSON Value row with the
stored u128 timestamp. The locked serde_json default Value numeric
domain admits the original values at or below u64::MAX; above it the
json! conversion panics. Original cold archive tests explicitly exercise
u128 storage, which must remain unchanged.

The candidate shares a checked conversion at the existing row projection
boundary. It preserves the exact selected rows, active-state selection,
limit/cursor semantics, private ownership, archive deadlines, and existing
SDK wire budget; it fails the query atomically on an unrepresentable
selected timestamp. No storage, owner policy, cryptography or recovery
behavior changes. A row beyond the original page limit remains unconsumed.

Actual Rust 1.95.0 locked dependency differential with synthetic records:
in each checked and release-style build, 4,096 original row projections
and 374 full original archive page serializations match byte-for-byte.
Two out-of-range timestamps, tested against both selected original row
and archive page, produce four original panics and four explicit candidate
errors. Two extra unconsumed rows preserve the original page. The added
stock test also ran successfully as an extracted test. The original
archive page is exercised on completed/failed synthetic requests only,
with no original live owner registry, authentication or actual retained
archive opened. Full crate and installed service are separate gates.
