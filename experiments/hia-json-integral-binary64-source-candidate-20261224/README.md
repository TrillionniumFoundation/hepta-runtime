# Finite binary64 integral JSON size and typed tree profile

Ordinary HIA integer-bitpattern implementation; no typed f64 syntax or FP
ABI is implied. The exact Runtime finite Number writer (serde_json 1.0.151
and pinned zmij 1.0.23 archive) is the reference. Admitted binary64 bits are
signed zero and exactly integral finite magnitudes below 2^53, for the
existing fixed decimal formatting range with .0; other values refuse
0xffffffff. The entire shortest nonintegral/exponential float formatter
remains open. Four independent bitvector bounds/exactness obligations;
200,434 actual x64 native calls, 100,539 exact original writer matches and
99,895 explicit unsupported inputs. No f64 arithmetic is executed by HIA.

HJSZ0004 is a further explicit typed tree version preserving exactly the
canonical UTF8 key profile's other 13 function bodies and 37 main blocks,
adding tag8 for this limited binary64 subset with explicit refusal.
4,019 actual original Rust Value trees and direct HIA matches, 2,318
supported binary64 records, 12 actual negative cases (nonintegral,
out-of-range, nonfinite, invalid keys/UTF8 and packet structure).
HJSZ0003/old candidate unchanged. Raw JSON text, broader floating format,
unrestricted nesting/cardinality, production route and complete machine
safety remain separate.

Reproduce the helper with exact previous toolchain/dependencies, pinned
zmij crate and the original line-ID decimal digit source; reproduce the
tree differential with exact #679 original Rust reference and #681 source.

No production or installation changes.
