# Canonical ScaleNet F32 transaction family

This independent family admits exactly 30 named tensors containing 1,047,612 finite F32 words (4,190,448 bytes). The separately supplied layout is duplicate-free, SHA-bound, versioned and checked against every fixed name, shape, offset and count. All arrays, including rank-one buffers, are present.

Only center and three head matrices are editable: four owned typed-ISA views totaling 3,264 words. The other 1,044,348 words must remain byte-for-byte identical. This does not increase the generic safetensors 2 MiB admission limit, the typed runtime's 16,384-word or 64-parameter limits, or the worker's 16 MiB request/output limit.

A transaction materializes the actual F32 stored words, re-admits the complete canonical state, checks the protected byte ranges and full candidate SHA, and reports exact squared edit cost. The cost is diagnostic; this family does not impose the HeptaNeuron Q147 radius or claim that its different geometry has that budget.

For finite F32 words a and b, |a-b|<2^129. Since 3,264<2^12, their summed squared differences are below 2^270. The exact core represents this sum at scale 2^-2148, so fewer than 2,418 magnitude bits suffice. Its checked 8,192-bit arithmetic therefore covers all admitted words and intermediate terms. No nearest-rounded cost is used.

## External DEV receipt

The gate requires the complete SHA-bound original receipt, its actual parent/candidate/layout identities and separately expected evaluator, original checkpoint and source-result identities. It checks all artifact role metadata and the nine declared DEV array identities. Decimal aggregate metrics must decode to exactly the same F64 words as their canonical Python float.hex spellings.

The fixed decision is strict mean-R10 gain with nondecreasing mean-MRR. The gate evaluates that predicate using exact differences of the stored F64 words. It does not re-evaluate neural activations, rankings, individual arrays, producer truth, split independence, or generalization. A receipt hash is an integrity commitment, not producer authentication.

The canonical file preserves the complete exported F32 state. It is not the original .pt container and does not assert preservation of pickle metadata or verify the external .pt-to-canonical export.

Any executed instruction failure or subsequent consistency/metric rejection restores every private editable word and returns the entire original canonical byte file. Unsupported operations, dtype/layout/shape errors and protected targets are prewrite refusals. A successful external predicate is reported only as acceptance on supplied evidence; production adoption remains disabled.

## Runtime boundary

The two explicit core operations are inspect_scalenet_center_heads3264 and transact_scalenet_center_heads3264. The authenticated existing weight_program_execute owner enforces complete artifact hashes, fixed geometry, protected-state and external-evidence scope fields; its existing guard, durable receipts, owner binding and bounded artifact pages remain in force.

Actual qualification must retain the original measured DEV decision. Manufactured tests of the acceptance branch are labeled as such and cannot establish model quality.
