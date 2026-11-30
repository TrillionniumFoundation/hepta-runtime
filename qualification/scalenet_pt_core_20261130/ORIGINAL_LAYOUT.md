# Compiled original ScaleNet storage layout

The two fixed 4,200,045-byte checkpoints have now been read by the frozen non-executing Python symbolic metadata extractor `ec34751e033edb155a72c26e01af812f5ff34237`. The complete files, fixed pickle bytes, ZIP extents and CRCs were checked before each descriptor was emitted. The actual container is the exact three-key selected-checkpoint wrapper `binding / selected_step / model`; the full model's selected step is2638 and the no-price model's selected step is2666. The previous bare-state assumption and its first actual refusal remain preserved in the extractor branch.

An independent read of all three retained JSON records verified their complete hashes, wrapper identity, all30 contiguous F32 tensor descriptions, thirty separate storage identities, the36-member inventory and adjacent extents. Both models contain1,047,612 words. Center uses complete storage1 (192words); the three heads use27/28/29 (1024words each), with no alias to any other tensor. Their payload offsets are181312,4184832,4189056,4193280. No parameter values or pickle execution were needed for this metadata review.

The compiled profile literal includes the whole checkpoint/pickle hashes, every member's full hash/CRC/extent/flags and all30 tensor mappings. The unchanged Rust `admit_original` still must independently parse the actual file, verify the whole identity and every pinned member, check the selected finite F32 words, and enforce the four exact, non-aliased storage shapes. The supplied descriptor cannot choose an original profile.

The new `original_layout_inspect` executable only performs this original admission and emits scalar/hash scope metadata. It never prepares or publishes a candidate, calls Torch, executes pickle or emits parameter words. Its CLI is:

```sh
original_layout_inspect original.pt
```

At this source freeze, no original private checkpoint has run through this new native inspector, no new Runtime ELF has been qualified, and no original positive transaction or scientific-quality gate is claimed. Public CI compiles the fixed literal and read-only executable, and runs only the existing whole-original-identity refusal control. It has no original weights and performs no model call. The prior public nine-control/Torch and retained eleven-control evidence remains separate.

The owner-bound research transaction continues to require the current real source session, policy, effect fence and complete inverse reservation. Metadata is not an ownership capability, write permission or adoption proof. The generic1024-element limit remains unchanged.
