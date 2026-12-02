# Portable native bias evidence

This is a small pure adapter toward the owner-bound Runtime planning interface. Its only public constructor accepts the opaque `VerifiedPlan` returned by the existing single-bias core's successful replay. There is no constructor or deserializer accepting caller JSON, H, scores, U, a signature or an ownership claim.

The adapter binds the original exact certificate bytes by SHA-256, preserves the mathematical and scope fields, and replaces all six parameter/cell words with fixed-width 8-byte little-endian lowercase hex strings. Other integer fields must fit the exact JSON binary64 integer range. The entire new frame must fit the unchanged 64 KiB cap after all scope fields are included. The returned bytes have their own full hash.

This prevents the observed V8 JSON-number precision loss from entering a future MCP parameter-edit path. It leaves the original PR216 core and its eight already-qualified controls unchanged. The adapter cannot grant source ownership, model writes or adoption. A future retained-session owner must construct the graph internally, run the core, retain its opaque successful replay and publish these bytes. A portable JSON record is evidence, never a re-importable mutation capability.

The three necessary pure controls check signed zero and maximum finite parameter bytes, reject unconverted oversized integers/schema widening/duplicate parameter fields, and refuse a final frame one byte over its cap. They do not construct a graph, run a model, solve a policy or rerun the eight core controls. Source/build and test receipts are separate; until those exist this adapter is unqualified source.
