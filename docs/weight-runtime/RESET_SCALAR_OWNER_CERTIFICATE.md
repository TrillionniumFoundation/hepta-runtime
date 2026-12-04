# Native Reset scalar certificate bound to artifact-owner bytes

`weight_reset_scalar_certificate` joins the existing immutable weight artifact
owner to the independently qualified exact Reset scalar checker. This removes
the previous need for a Python orchestrator to supply the candidate's four
parameter bytes to a separate verification executable.

The tool is read-only. It neither publishes an edit nor adopts a model. A
successful result carries `effect_authority=false`, `production_admission=false`
and `incumbent_adoption=false`. Restoration remains the existing explicit
`weight_artifact_restore` operation. A failed proof does not delete a candidate;
it remains an immutable research artifact.

For the separate native edit/proof/inverse lifecycle with durable same-request
recovery, see [the fixed Reset roundtrip](RESET_SCALAR_ROUNDTRIP.md). That new
tool does not change this read-only tool's contract.

## Supported contract

Only `hepta.reset-linear-reward.scalar-envelope.v1` is accepted. The declared
law has drift `-1/2`, diffusion coefficient `1`, discount `1`, running reward
`x`, recurring reset cost `1/20 + r²/4`, no reset delay, and scalar reset height
`r ∈ [1/4, 3]`. The unedited height is `1/2`; the initial belief is equally
weighted at `1/4` and `3/4`; the assumed one-time edit fee is `1/100` in unitless
fixture utility. These values are compared to a compiled typed contract.

For this declared law on the nonnegative state half-line,

\[
K(r)=\frac{r-1/20-r^2/4}{1-e^{-r}},\qquad
V_r(x)=x-1/2+e^{-x}K(r).
\]

The verifier recomputes the compact-domain global gap, strict improvement over
the baseline, belief-weighted gross value and net value after the declared fee.
It does not authenticate the law as a real market, measure a trading fee,
qualify a stochastic simulator, or prove a whole-network/global-policy optimum.
A positive gross improvement at every finite state does not imply uniform net
improvement on an unbounded state domain after a positive fixed edit fee.

## Artifact admission and original baseline

The only artifact format accepted is the original 76-byte qualification
container: one `reset_r` tensor of dtype F32 and shape `[1]`, the fixed 64-byte
safetensors header and one four-byte little-endian payload. The entire original
container commitment is
`19f70a6ed8602783aa620b32aa52a8b284e39cb6580d35c455869c0d9afaa74b`.
The strict container identity deliberately excludes even alternate header
serialization of an otherwise equivalent tensor. This is a finite fixture
contract, not a new general safetensors parser.

The caller selects an original `wa1_` patch ID and complete expected candidate
and baseline SHA256 values. Neither a path nor a parameter word is accepted as
a top-level tool argument. The artifact owner:

1. Checks the private store and immutable manifest identity, original-patch
   kind, expected hashes and the sole recorded index-zero edit.
2. Opens the actual candidate through the existing descriptor-relative owner
   admission, checks its private single-link identity, reads all 76 bytes, and
   matches the complete SHA and replacement word to its manifest.
3. Opens the recorded original source through the administrator-configured
   workspace roots. It requires the source still to exist, be singly linked,
   and contain the exact fixed baseline bytes. An externally supplied replacement
   word is never used as a substitute for either read.
4. Applies the recorded inverse in memory and requires complete byte equality
   and SHA equality with the original source. The inverse is not published by
   this read-only call.
5. Retains both descriptors through the proof. Before returning, it rereads
   both descriptors, checks complete metadata, rereads the manifest, and opens
   the current paths to reject ordinary inode replacement or concurrent writes.

These observations bind the bytes read during this operation. They do not
cryptographically authenticate a privileged same-UID writer, prevent future
mutation, or attest the producer's execution history. The manifest digest in
the result is explicitly a canonical JSON digest, not the raw manifest file
digest.

## Wire request

The strict schema accepts these fields and rejects unknown top-level fields:

| Field | Meaning |
| --- | --- |
| `profile` | The exact profile above |
| `artifact_id` | Original native `wa1_` patch identity |
| `expected_candidate_sha256` | Complete candidate container digest |
| `expected_baseline_sha256` | The fixed original container digest |
| `expected_implementation_sha256` | Native named-source identity described below |
| `plan_json`, `expected_plan_sha256` | Exact prospective plan bytes and digest |
| `certificate_json`, `expected_certificate_sha256` | Exact certificate bytes and digest |
| `source_files` | Exactly `generate.py` and `THEOREM.md`, each as path plus UTF-8 contents |

The source contents are compared to the plan's pins and are never executed.
The actual F32 candidate and baseline are supplied to the arithmetic core only
by an in-process capability constructed inside the artifact owner. A request
containing top-level `candidate_f32_le_hex`, `baseline_f32_le_hex` or `path` is
refused. The certificate still declares parameter words as claims; those
declarations must match the words actually read by the owner.

## Exact arithmetic and limits

The mathematical core preserves the qualified standalone v2 algorithm:
positive Taylor order 32 with an exact geometric tail bound, reciprocal bounds
for the negative exponential, exact concave-quadratic extrema, independent
derivative-sign tests, and complete ordered partition coverage. Every claimed
leaf/global bound and gain must equal the independently recomputed fraction.
The actual F32 payload is decoded with integer sign/exponent/mantissa logic.
No floating-point exponential participates in acceptance.

The compact-domain target is `1e-8`. At most 4,097 leaves are admitted, with
dyadic endpoints whose denominators are no larger than `2^60`. This dyadic
restriction bounds verifier work; it is not a mathematical impossibility claim
about other partitions. Individual rational integers are capped at 4,096
decimal digits. The plan is at most 32 KiB, certificate at most 4 MiB, each frozen
source at most 64 KiB, canonical request at most 6 MiB and result at most 128 KiB.
The canonical-request limit is enforced after MCP transport deserialization; it
does not claim to bound the transport's initial allocation.

One non-queued worker is admitted per process. A single 30-second cooperative
deadline starts at admission and covers validation, owner reads, arithmetic,
final recheck and serialization. No phase renews it. A detached retained task
keeps the descriptors and permit after its RPC future is cancelled; the permit
also moves into the blocking arithmetic closure and returns for final owner
checking. It is released only when actual work terminates, not when a client
stops awaiting a reply. A cooperative deadline is not a hard process kill or a
whole-process crash-compensation guarantee.

## Source and executable identities

The native source identity uses the domain
`hepta-reset-native-owner-named-source-v1\0`, followed for each named file by
UTF-8 path, NUL, big-endian u64 byte length, and exact contents. It includes the
native adapter, arithmetic/schema/contract, owner join, artifact/tensor/file
admission sources, server registration, module declarations and Cargo inputs.
The complete list and per-file hashes appear in the result. This is not a
complete executable identity; the qualification separately binds its built
Runtime binary.

The prior standalone v2 source identity
`d6f25b3298f3871aaaa3bd2d83148d06e8a685a11f2e2ba574fda95fa9a52589`
is retained only as a historical algorithm reference. It cannot be passed as
the native implementation identity, and its previous qualification is not
silently relabeled as this native owner's qualification.

The registered tool is Linux-qualified. It does not modify the installed
controller, worker policy, serving model, or service configuration. See the
separate source-bound receipts in `qualification/reset-native-guard-20261204`
for actual tests, stdio observations and retained preparation failures.
