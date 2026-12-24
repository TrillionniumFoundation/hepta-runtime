# Contextual native raw JSON stream sizing after exact original preflight

New explicit alternate HIA source profile. All original 64 functions from #693 retained exactly; five pure/data application helpers added. Calls the exact same full-number grammar/UTF8/duplicate-key/node-depth preflight with identical fixed bounds and checks the original arena allocation requirement before streaming the admitted source. It no longer builds an intermediate output arena for its sizing computation. Strings use the unchanged native decoded Unicode scalar helper and native byte cost; numbers use original source-bound numeric classification/conversion and finite length. No default or installed Runtime change.

Actual direct x64: 5,546 candidate and original native application calls each; 5,516 exact original Rust Value writer results and two original numeric refusal matches, 24 grammar/capacity refusals, four explicit original scratch/arena controls; all 1,112,064 Unicode scalar encodings independently match actual Rust string writer length. Three local bounded arithmetic proof obligations. The first and second earlier test report variants retained (the final proof report omits a redundant progress formulation); exact source and actual output unchanged. This is not a complete general stream parser proof.

Actual fair paired three-arm warm-scratch CPU test (C caller only, actual original single native, actual stream native and exact pinned Rust raw Value writer). 327,645 timed calls, 27 same-process triplets per case, deterministic rotated order. Native stream improves its own original HIA raw path in six of seven median contexts while numeric is slightly slower. Crucially, the actual Rust baseline remains far faster; no claim of exceeding it.

| input | stream vs previous native | stream/Rust slowdown |
| --- | ---: | ---: |
| short | 1.152x | 467.8x |
| plain ASCII | 1.637x | 256.5x |
| escaped | 1.429x | 23.5x |
| Unicode | 1.527x | 109.5x |
| mixed | 1.033x | 543.9x |
| numeric | 0.986x | 3394.8x |
| integer | 1.150x | 81.2x |

Exact raw CSV and per-case timings retained; these are process CPU on this host, not physical all-target or end-to-end installed Runtime results. Rust serializes the same original Value type and each timed batch verifies exact output size. HIA scratch reused, Rust internal parsing/serialization allocations included; no separately timed cold allocation. No C++ serializer with identical formatting is asserted here. The native decimal parser is a major candidate bottleneck; exact narrow source specialization may help but broad parity remains open.
