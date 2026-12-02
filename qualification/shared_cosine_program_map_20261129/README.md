# Authenticated shared-cosine program map

This read-only Rust component joins the fixed checkpoint's named stored tensor to
both of its shared projection paths, both normalizers, the class scores, the
target and retained task partitions, the parent reference distribution and the
local compiler objective. It calls the existing authenticated source loader;
it does not call the compiler, numerical forward, gradient or transaction API.

## Source and scope

The source adapter accepts only the three previously qualified complete original
checkpoints and their matching complete train/DEV basis archives. Original
`out.1.weight` is stored as F32 [256,96]; the logical [96,256] transpose is
checked byte-for-byte against cached W0 before any role is assigned. The original
encoder is not executed, and the other tensors are protected rather than given
invented semantic labels. This is an explicit known profile, not a pickle decoder
or an inference of an unknown network graph.

The graph exposes K W and T W as separate consumers of the same parameter.
It also retains W_parent, authenticated labels and the symbolic parent
distribution in the retention KL, so the objective has no hidden dependency.
Source digests bind the actual compiler, DEV selector, source readers and
two-sided differential implementation. The map's SHA covers its compact
serde_json serialization before the SHA field itself is added.

The compiler recipe is described accurately as derivative-assisted:
one analytic target-CE gradient, sixteen exact JVPs, a rank-16 local quadratic,
four fixed DEV choices and an exact represented-F32 radius. The target-NLL
quality flag is separate from retention-first winner selection. Neither the map
nor a positive quadratic prediction proves quality, global NDU optimality,
Call/Put semantics or production authority.

## Algebraic constraints exposed to a planner

For the unclamped real-valued domain, G = W W^T determines every score.
A right orthogonal change preserves G; any nonzero global factor scaling
preserves normalized scores while projected norms remain above epsilon.
A symmetric 96-by-96 G has 4,656 coordinates and the common positive scale
does not affect scores, leaving at most 4,655 score-identifiable coordinates.
If W has full row rank, the differential W -> G has a 19,920-dimensional
kernel (24,576 minus 4,656). Actual rank is not computed by inspection.
Finite inputs may create further unidentifiability. Stored-F32 rounding and
backend arithmetic need independent validation; these identities do not authorize
a purported exact floating-point edit.

The domain, alias, state, First-Passage/Reset and NDU assertions remain explicit.
Unmeasured features and objectives are not inferred from tensor names.

## Validation sequence and accounting

The first branch qualification runs formatting, locked compilation, Clippy and
four focused controls. Its analytical gauge fixture uses three tiny synthetic
head score contexts with an independently hand-computed Gram-matrix reference;
these are not checkpoint forwards. Actual checkpoint inspection is gated to the
first PR opening, after the formatted source is frozen and reviewed.

The actual driver downloads the already-public seed-137 archive once, checks
the complete archive and both source member hashes, and extracts only parent.pt
and basis.npz. The historical held member remains opaque. The driver independently
reads six NPY payloads and the original stored tensor transpose using Python's
standard library. It checks the resulting hashes, label partitions and capability
scope, then tests create-only replay and one-byte source corruption refusals.
The corruption controls write two private negative fixtures, never modify the
authenticated originals, and do not execute a model.

A successful inspection is one actual authenticated source read, zero checkpoint
forwards, gradients, compiler invocations, candidate edits or promotion decisions.
Child CPU, read/parse/map/write wall time, all failed attempts and the public map
hash are retained. Public output is metadata and hashes only. This offline CLI
accepts controlled file paths; it is not a server admission boundary.

The pure `inspect(checkpoint_bytes, basis_bytes)` API can be attached later to
the existing owner-bound session reader. The map itself grants no edit capability,
budget, new owner identity or authority to write an artifact.

## Invocation

    hepta-shared-cosine-program-map parent.pt basis.npz NEW_MAP.json

The output is created exclusively and synced. Every authenticated inspection
returns a static program map; corrupt or mismatched source bytes return REFUSED
without semantic roles. Existing output files are never overwritten.
