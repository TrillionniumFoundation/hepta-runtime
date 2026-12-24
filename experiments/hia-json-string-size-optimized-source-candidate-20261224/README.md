# Contextual HIA JSON string-length optimization

Independent explicit source alternatives to the exact bounded string case
from #670. They do not modify the stock assembler, compiler, checker,
foreign-buffer extent or production path.

1. Eight-byte fast path with source-bitvector-proven exact escape predicate;
   slow path reuses the exact original byte cost helper. Eight SMT obligations
   including all-u64 predicates and bounded loop checks.
2. Branchless word lane classification/count, with exact boolean masks,
   multiplication-based masked population count, and seven-way short
   escape classification. Ten source obligations. An initial ordinary SSA
   duplicate was refused and the source uses distinct tail names.
3. Contextual source inlining of the pure straight-line helpers in the
   bounded loop: 15 calls expanded, 69 exact pure duplicate operations
   removed, 120 canonical ops and no calls remain. All six block exit
   transitions are independently symbolically checked against prior source,
   with the same memory read operations and checked shift constants.
4. Two explicit existing checked v5 scalar register plan candidates
   (loop-pinned and use-weighted, 50 and 101 assignments). Stock register
   layout validation, exact independent witnesses and actual interference
   controls refuse. No caller-clobbered registers introduced for v9 word
   operations. No change to the validator or machine emitter.

Actual per-variant direct HIA x64 differential: 7,053 input cases including
2,048 ASCII-position controls and up to 1 MiB, against exact original
Runtime serde writer and prior verified HIA source where applicable.
Both selected plan objects separately run all 7,053 cases. No bytes
changed in the input. Source equations and block transitions are not a
complete proof of the machine ISA or arbitrary caller allocations.

Replay using the previous exact #670 reference and baseline shared
objects; each verifier records its own exact output. The inline generator
rewrites the verified count source explicitly, not with a hidden compiler
pass. Plan generation is an agent-supplied explicit choice and existing
stock checker, not an optimization claim by itself. Separate same-host
paired benchmark evidence is being collected. No production activation.
