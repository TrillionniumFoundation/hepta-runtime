# Explicit HIA Value decoder native lowering

This private successor binds the exact original decoder in Runtime commit
a5c305f20d37bed60db85e019da93d9680f1fbce. The frozen source remains
122,927 bytes with SHA-256
7149d4eec320169e985a17f6e9c78f09832a401b178a1afee0df256cd28400e9.
The original direct d3e2/B3 image is 167,648 bytes with SHA-256
418e4b2afd87e247ba081aaa2cead1856a62ad78a89c635d96d6e00297b8b2b1.

The HIA stage binds the full original image digest, private function IR and image
slices, all seven called dependencies, and original eleven-byte prologues. It
emits the drive, little-endian load, and little-endian store lowering. The stage
then writes the declared relative calls and fallback jumps. No assembler
executable is used to construct a product. The assembly is a development encoding
reference; it is not executed as the product.

## Preserved behavior

The drive keeps the original loop, finalization, inner-context restoration and
publication order. Its direct span path admits only complete, nonwrapping,
disjoint output and workspace views with disjoint argument and result cells.
Within a canonical non-key string, it batches ordinary ASCII, complete short
escapes, and complete non-surrogate Unicode escapes inside the already-copied
input chunk and the existing arena extent. It preserves all hex scratch words.
The original callees handle every other grammar step, invalid byte, partial
escape, surrogate, UTF-8 transition, key and numeric token.

The word helpers perform one little-endian access only when all eight bytes fit
the original view. Short or wrapping views use the unchanged original byte loop,
including its partial writes and SIGILL boundary. Overlapping drive views use the
original drive continuation. The complete output, workspace, return and trap
state must match the frozen original.

External feed size, workspace-growth requests, numeric-child admission,
independent RawValue contexts, original nesting and reply limits, cancellation
ordering and the parent's original thirty-second deadline are unchanged.

## Actual private qualification

Two real HIA stage builds and constructions produced identical 168,851-byte
images, SHA-256
e53c8e0bc12f4d4e788f4b71f3cb3896abc8db7438e8d1facab06643d3fcbc0d.
The stage is 68,182 source bytes / 1,466 operations / 146 blocks / 18 functions.
The stage image is 67,495 bytes with SHA-256
1ac50d945975b3d407a842e933c1e564ca67d3af2eb6337bef326eabe3489512.
Restoring the three original prologues reproduces the full original image prefix.

The actual private comparison passed 727 pairs / 1,454 native invocations:
600 normal pairs and 127 original SIGILL pairs. Every before/after snapshot
contains the full 524,288-byte shared mapping. The gate also passed 21 constructor
controls, including complete image mutations and short capacities. The existing
120-second observation limit and five-second per-child CPU limit were preserved.
Actual QA took 23.940405141 seconds; all children were reaped and inputs retained
identical bytes and modes.

This evidence qualifies the private lowering comparison. The original 1,533
complete Value cases, original parent methods, maximum public reply, default
parent selection and whole Runtime qualification remain separate gates. No
qualification is transferred merely by a source pin or this source checkpoint.
