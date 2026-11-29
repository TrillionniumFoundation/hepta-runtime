# Canonical depth boundary qualification

The Rust reference wraps its Value programmatically. The native QA fixture
decodes the same shallow value with the actual HIA decoder, then adds explicitly
declared QA-only array or object nodes. This preserves the production decoder
depth policy and existing payload bytes. Objects use the original value key.

For each container, the 24 fixed cases cover null at 0, 1, 126, 127, 128, 129,
130 and 256 wrapper levels, and a shallow object containing a supplementary
Unicode key, U+2028, negative zero and 1e21 at 125, 126, 127 and 128 levels.
Root depth is zero; a value beyond depth 128 fails in the original order.

All 14 successes matched original bytes and actual native SHA digests.
All 10 depth errors matched the already-written original partial bytes.
The unchanged canonical HIA source is
795abbdd9736b8a18a7df67918ec6ed094b45ade9d434cebb89f1cd982ef7b6c.
The actual gate completed 524 calls and 158 complete base/fast frame pairs in
0.316853504 seconds under 120. Independent full readback took 0.184929542 seconds
and reconstructed 104,328,032 original five-segment bytes / SHA-256
9e3e7e75e680104a60fa61a79bb07d25f8f6ec401295636586dfbf7ba8727e7a.
It reassembled actual frame output and rechecked every native final digest and
error partial against the original.

Reference binary:
6c5de9e4050d3622668180a3ed3bd4da2225544b737ec64790ab37e171b5d71e.
Fixed cases:
b84b50b654323c30f9e8414b1e6ef5dfa907dac6ce51f913cee4afdf604ee62e.
Complete original output:
b1695d93fb002a4ebbcc7fe7e57db06cdc9debe50071f2e81f23b49a5183b2c3.

Complete inputs, outputs and independent readers are retained with the owned
Evidence flow qualification. Default-route and whole-runtime gates are separate.
