# Checking the eight-mask Core by finite induction

Run `python3 -IB induction.py --hepta "$ROOT"` with the trusted checkout
and environment used for `trial.py`. This optional check reads the actual
verified Core and expands SSA blocks into expressions. The claim is scoped
to the pinned HIA program and the modeled Core operations.

Given eight arbitrary unsigned bytes, each representing an allowed set of
profiles, `cover` returns the nonempty mask intersecting every set with
minimum population count and then minimum numeric value. If no mask
satisfies the predicate, it returns zero. To encode fewer slots the
planner supplies 255 for each unused slot. Every nonempty candidate
intersects 255.

## Why the finite checks cover arbitrary combinations

1. The script checks the entry, constants, SSA edges and returns. The
   frame accepts length eight, loads bytes 0 through 7 in order, calls
   `cover` and widens the result. Other lengths return zero. The check
   rejects unexpected loads and calls in these blocks.
2. The match expression must be a conjunction of eight separate terms
   of identical shape, one per input. For every candidate from 1 to 255
   and every byte from 0 to 255, the common term is compared against
   intersection of sets of bit positions. This factorization covers
   every combination of the eight terms.
3. The Hepta interpreter evaluates the actual `size` function for all
   256 byte values. Its result must equal the cardinality of the
   corresponding bit set.
4. At the head of iteration `c`, the saved mask is the best earlier
   match, or zero with sentinel width 9. The script checks the initial
   state at `c = 1`. For every `c` and every possible saved mask below
   `c`, it evaluates both outcomes of the predicate. Each must preserve
   the invariant for the enlarged prefix. This also checks combinations
   of outcomes that might never arise from real claims.
5. Exactly 65,280 transitions are checked. The next iteration must
   preserve the masks and increment the candidate. Only candidate 255
   can exit, returning the saved result. This establishes termination
   and the stated minimum for the modeled loop.

The 326,656-byte trace contains the 256 widths, 65,280 Boolean predicate
results in candidate then slot-byte order, and the four bytes
`candidate, prior, accepted, chosen` for each transition, ordered by the
first three fields. Its SHA-256 must match the independently calculated
reference in the script.

The argument relies on Hepta's Core verification, the interpreter for
`size`, the stated scalar semantics, valid buffer capabilities and this
custom checker. The result is a bounded program-specific check. It
does not establish native lowering correctness, verify Python or Node
policy code, authenticate inputs, or certify devices or applications.

The [observed induction trace summary](induction.json) includes the
counts, Core identity and ordered digest.
