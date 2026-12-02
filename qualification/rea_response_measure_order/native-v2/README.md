# Immutable ELF response order and measurement

This checkpoint qualifies the private ELF RecordOrder and response-budget measurement components against the unchanged original full-crate observer. It does not qualify the response writer, session retention, a default public tool call, or the complete Runtime.

## Actual result

The fixed 682-case matrix completed 699 observations, 32 private controls and 105,029 actual HIA calls in 104.540372856 seconds under the unchanged 120-second native deadline. All observed results matched, including the order-query trace, exact budget counts, the original buffered-part refusal boundary, numeric-child behavior and immutability of the held Value arena. There were 34,341 actual numeric calls.

The complete original-frame reader subsequently ran on the identical closed capture on Mac under the same 120-second limit. Its recorded wait returned zero after 58.955446917 seconds. It reconstructed all 105,029 original frames and verified every workspace preimage hash. The original five-part frame stream contains 79,327,118,967 bytes and has SHA-256 bf2d8f1f5221c1a349be4cdacf29004c330a47378f3c18a1667918e3b4478f8d.

The six-part lossless capture also retains the complete before-workspace bytes. Its logical size is 121,309,734,732 bytes. The writer receipt covers 1,799,355,974 encoded body bytes with SHA-256 74793fdd89ed62a983936806f5215304e63842e3310cbe80c1f32cee855e3e5e. The complete file includes the original 56-byte footer; its independent full-file digest is bound by the CAS manifest. The two digest domains are deliberately separate.

## Source and image identities

| Component | HIA source SHA-256 | Actual image SHA-256 |
| --- | --- | --- |
| Response measurement | 7c3117fc7dc76b7786c1943a72d08a7877dab45cacf5d49683461bca37d24f23 | bef4d2ab4eb578e07faa2715b0fce04bff887f5be2bd731ce4773efcde0ef634 |
| ELF order with retained per-Value cache | 0d810b25d9c2f6e415199cb04b46c199894aacab10e12d9dbc790fb37770bf59 | 49945d4ca2822cf0f9d70bcf2a6dc3deb0f0702fd44b26a578966eaca45fa508 |

Both were built through the original full NativeBuild dependency check at compiler commit d3e2c90173cf733e42b299d0c4274df4b593a12f, with the fixed B3 image bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0. This is the separately pinned development fixed point. It does not inherit a matching-source cold qualification from another compiler revision.

The original reference is the complete Rust 1.95 build with its original manifest, lock, default features and profile. Its executable is 1,117,568 bytes, SHA-256 6c5de9e4050d3622668180a3ed3bd4da2225544b737ec64790ab37e171b5d71e. The complete original source and build-artifact closure is included in the desktop CAS, together with the actual HIA construction outputs.

The earlier uncached order source is retained as a historical candidate. Its interrupted matrix is not relabeled as a completed qualification. The retained-cache successor removes only the per-query cache reset; initialization still creates a fresh cache for each immutable Value. A caller must never reuse that cache for another Value.

## Preserved semantics and scope

The HIA modules borrow an actual completed Value arena as read-only input. Object order uses the original ELF schema and producer annotations, including original JavaScript integer-index enumeration, deferred array-element shape checks and the original finite-number conversion. It does not infer successful schema admission from report validation or Evidence construction alone.

Measurement preserves the original 8,192-code-unit string chunks, 16,384-code-unit generator threshold, 65,536-code-unit buffered parts, generation-before-flush error order, complete-part overflow point and receive-buffer/string-length precedence. It retains the original measurement envelope, which predates the separate resultType field of the actual CallToolResult serialization. The final wire must be qualified independently.

The explicit declared/counting order callback in the qualifier is a QA observer. It is not a product implementation of generic object order. No Python callback is claimed as a production HIA dependency.

## Retained failures

All earlier source-author failures are included. The first native matrix timed out under the original 120-second limit with no observed mismatch in its completed prefix. After the single per-Value cache correction, the full native matrix passed; its Linux full-frame reader still timed out under the same 120-second readback limit.

The first Mac readback produced a complete original-frame PASS output but its new outer wrapper incorrectly compared the whole-file SHA with the body-only writer receipt. That outer run remains a failure, and its unpersisted child wait code is not reconstructed retrospectively. The corrected data-only successor first saved the actual wait result, then checked both the complete CAS file digest and the original body/footer contract. No native product was rerun for either Mac readback.

## Complete evidence

package.json identifies ordered 24-MiB parts for two archives. The desktop archive contains all five selected completed roots: both native matrix attempts, both image-build roots and the complete original Rust observer root. The Mac overlay contains all completed author, driver and reference roots, both Mac readback attempts, their exact scripts, full output and process receipts. Duplicate objects are referenced by their full SHA-256 from the desktop archive; original symlink contents and all logical modes are recorded without following them.

Run the included verify.py with this directory and a new output path to independently read every archive part, every full object, every logical member and both dependency manifests. It performs no product execution. The original unchanged full-frame reader and its inputs are themselves preserved inside the archives.
