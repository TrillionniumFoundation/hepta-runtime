# HIA bridge for exact QVI label rows

The frozen host bridge maps a supplied exact row `m + c delta - tau` to the existing qualified WSP28 HIA affine-margin kernel.

For 1..90 coordinates and |delta_i| <= 1, choose a power of two s >= max(1, max_i |c_i|, |m-tau|/256). Use rhs=(m-tau)/(16s), a=-c/s and d=delta/16. The kernel's rhs-a.d equals the original slack divided by 16s. Exact Fraction outward encoding and positive rescaling preserve an enclosure. Strict positivity uses a conservative positive grid threshold; NOT_CERTIFIED does not mean infeasible.

## Actual finite qualification

Source was frozen and published in commit 0177f58a8845bd308d5a884c981481ee66912dd0 before the unique qualification. Independent static review is under reference/postreview_20261214.

Operator job 1a2757c21d0-10ced-1a317 succeeded with exit 0. Its qualification has 11 native calls and seven host input refusals, all passing, in 0.008710287045687437 seconds of program time. It reused the 31,848-byte native image with SHA256 dbc512b30fcf613f40ee332bb1f45503f3ed3ffef5c9342ecf3c86aab98649a2. There were zero native rebuilds, model/optimizer calls, private-array reads or parameter edits.

Cases cover positive/negative orientation, weak/strict ties, strict grid and sub-grid boundaries, 90 terms, RHS bounds, large exact cancellation and conservative rejection for a tiny delta with a huge coefficient. Seven host cases reject empty/oversized/mismatched vectors, a radius violation, implicit float input, a nonboolean strict flag and an oversized Fraction.

The result qualification_attempt_v1/QUALIFICATION.json has 11,847 bytes and SHA256 a2040d0a834c39091dc7bbb05733afa58270f78d918d32047739416da3150760. The exclusive attempt, pre-call record, outer source and operator records preserve consumption and failure semantics.

This qualification covers supplied affine interval cases on this fixed binary/profile. Actual model provenance, nonlinear feature computation, CE/Brier quality, policy rollout, general NDU improvement and production adoption remain separate obligations. The QVI successor keeps this bridge out of scientific candidate selection.
