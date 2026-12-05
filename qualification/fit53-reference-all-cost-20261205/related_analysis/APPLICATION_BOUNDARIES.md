# Applying the dominance lemmas to these two native objectives

The original `NDU_All_Cost_Dominance_Lemmas_20261205.md` is retained byte-for-byte
with its source provenance. This note limits the application of its
linear-versus-clipped corollary; it does not change the frozen core, experiments,
or original mathematical document.

The direct inequality saying that a zero-future-fee SUBMIT candidate's linear
gain is at least its NDU gain at C=0 assumes the same random future fee `F` in
both compared objectives. That mathematical premise must not be silently
identified with the two native fee representations.

Here the original linear profile uses the actual F64 edge fee words. The
cost-only NDU profile separately rounds each such word to Q32 using
nearest/ties-to-even. Each conversion contributes at most `2^-33` in utility
units. At most six future edges are possible, so their total discrepancy is
bounded by `6 * 2^-33` on every path. The valid application is consequently

`D_linear_F64 >= D_NDU_Q32(C=0) - 6 * 2^-33`.

A certified NDU lower bound of exactly zero is insufficient to conclude native
linear noninferiority from this inequality. The terminal-preserving compiler
retains separate original linear and Q32-NDU advantage gates. A strict NDU
lower bound exceeding this explicit bridge could instead justify that part of
the linear comparison, but no such shortcut is used in the frozen all-C run.

The all-C affine/concavity argument itself uses one fixed Q32 fee law throughout
and remains valid. At C at or above two units both fixed policies have utility
`-1`. Strict gain is required only at the declared C=0 cohort objective, never
at every cost. Neither argument establishes a population decoder, a market
law, an unknown architecture's attainable optimum, or production adoption.
