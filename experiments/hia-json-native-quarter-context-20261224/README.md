# Explicit exact-quarter decimal context specialization

This is a distinct explicit HIA source optimization, not an optimizer or default change. A new lexical fast path admits only a signed canonical integer part with one to six digits and a fractional spelling 0, 5, 00, 25, 50, or 75. At this bounded magnitude the numerical quarter is exactly representable in binary64. The original Rust writer uses fixed decimal format for this range. Shorter fractional decimal grids cannot represent the odd quarter at this precision. Four local rational representation/grid obligations passed, but no general shortest-decimal proof is claimed. Any other lexeme returns unsupported and is routed to the exact existing original full native converter by the new explicit application branch, not a gate alteration. Original grammar preflight and existing resource behavior unchanged.

Standalone actual direct native helper: 110,219 calls, 100,204 supported and exact original Rust writer matches, 10,204 actual original native decimal+finite size matches, 10,015 unsupported and 4 extent controls. Whole raw application: 6,046 actual candidate, previous stream and previous original native calls each; 6,016 Rust writer sizes equal, two reference numeric refusals and 28 other controls retained. Exact 68 other stream functions and new helper preserved, only stream number-kind branch selects this limited source path.

Same-process three-arm warm raw CPU campaign (prior stream, quarter source variant, pinned original Rust Value writer), 328,050 actual calls, 27 rotated triplets per context. The quarter-heavy and short fixed-quarter workloads benefit substantially; unrelated cases do not reliably improve. Whole raw HIA still does not outperform Rust.

| input | quarter source vs prior stream | quarter source/Rust slowdown |
| --- | ---: | ---: |
| short | 14.895x | 30.5x |
| plain ASCII | 0.999x | 241.3x |
| escaped | 0.993x | 26.5x |
| Unicode | 1.022x | 109.5x |
| mixed | 1.027x | 709.0x |
| numeric | 1.088x | 3843.7x |
| integer | 1.013x | 61.1x |
| quarter-heavy | 46.583x | 32.7x |

All actual raw timing rows and negative observations retained. Both HIA paths use warm caller scratch. Rust parses and writes Value with the same exact numerical representation output; no C++ claim. This is an AI-authored explicit context source specialization and scoped empirical performance, not proof of general language performance or deployed NDU optimization.
