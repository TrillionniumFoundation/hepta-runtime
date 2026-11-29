# Fixed shared-cosine capsule admission

## Status and purpose

This adds a prepare-only branch of `rea_model_session_weight` for the three
original CREMA-D shared-head research sources. It closes the transport gap
between an existing server-owned REA snapshot and the bounded source/proposal
checks. It does not execute the separate native compiler or transaction crates.

At this source revision, build, ownership and malformed-input checks must be
read from the exact-head CI run. Public synthetic tests deliberately fail the
original-checkpoint allowlist. Positive admission of the three private sources,
the new Rust compiler's actual selected bytes and their own held evaluation
remain separate controlled qualifications. No original checkpoint or feature
cache is included in this repository or its public CI.

## Wire contract

The existing `rea_model_session_open` accepts GGUF and safetensors. This change
does not make it a general PyTorch or NPZ parser. A local helper packages these
raw files into one new fixed safetensors research envelope:

| Tensor | Actual dtype | Actual shape | Bound |
| --- | --- | --- | --- |
| `parent_pt` | U8 | [3286207] | Exact complete original PyTorch bytes |
| `basis_npz` | U8 | [byte length] | 1 through 4 MiB, exact original digest |
| `candidate` | F32 | [96,256] | 98304 little-endian bytes |
| `selection_json` | U8 | [byte length] | 1 through 64 KiB, native compiler bundle JSON |

There are exactly four tensors and no metadata. The header is at most 16 KiB
and the complete envelope at most 9 MiB. Its four nonoverlapping extents must
cover the complete payload without gaps or trailing bytes. Dimensions are
checked against the retained parser's actual index, not caller-supplied values.

The optional helper `scripts/package_shared_cosine_capsule.py` runs only in the
authorized private workspace. It requires the four exact input digests and
creates one new mode-0600 file without replacing an existing path. It uses no
network and emits only the envelope digest, size and non-admission status.
Packaging is not source or quality certification. Keep original data and the
resulting envelope out of public Git and public CI.

Open that envelope through the existing allowed workspace capture route.
Then submit the exact retained ID and complete **envelope** SHA-256:

```json
{
  "session_id": "rms1_<existing retained identity>",
  "capsule_sha256": "<complete safetensors envelope SHA-256>",
  "profile": "shared_cosine_cremad96x256_capsule_v1",
  "operation": {"kind": "shared_cosine_prepare"}
}
```

The request accepts no source path, state directory, owner, executable, custom
radius, edit list, authority token or alternate operation. It remains inside
the existing 1 MiB request limit and 420-second RPC cutoff. Its own bounded
read/admission future has a cooperative 60-second timeout and a 60 KiB response
cap. Fixed-size synchronous hashing and verification run between yield points;
this is not an operating-system hard termination guarantee.
The server's native effect-owner permit remains held throughout admission.

## Checks and identity

The route resolves the current server owner and policy, authenticates the
retained manifest and index, opens the existing confined snapshot descriptor,
checks its complete SHA-256 and validates the four real tensor extents. It
never reopens the original workspace path. The same owner/policy binding is
revalidated before returning.

The complete contained PT and basis NPZ must match one of the three pinned
original pairs for seeds 137, 311 and 557. Only after the full PT identity
matches does the route interpret the reviewed fixed storage extent, verify its
own digest, and transpose the stored 256-by-96 head into the 96-by-256 factor.
No pickle is executed. The NPZ is bound by full original digest, not decoded
in this prepare-only stage.

Both parent and candidate reject nonfinite F32 words. Every finite word is
represented exactly as an integer times 2^-149. The fixed radius is checked as

```text
25 * sum((candidate_integer - parent_integer)^2) <= sum(parent_integer^2)
```

The subtraction is exact before squaring; it is never rounded back to F32.
For 24576 words the left side is strictly less than 2^576, so the existing
checked nine-limb integer covers every finite F32 pair. Overflow remains an
error. Signed zeros both map to zero. This separate fixed complete-head
counter does not enlarge generic `check_pairs`, `check_edits` or the generic
1024-element edit limit.

The selection member must have the completed non-promoting native compiler
bundle shape and agree with the actual parent, basis, head and selected
candidate digests. It must declare the fixed tied two-sided cosine graph:
beta 12, near-zero abstention at 1e-12, FP64 quotient of stored F32 inputs,
and the reviewed four-choice gradient-assisted method. A selected KEEP must
contain exact original head bytes. Duplicate JSON keys are rejected.

These checks prove byte and claim consistency only. Anyone with input access
can write a consistent JSON claim. The returned flags therefore remain:

- `selection_semantics_verified: false`
- `compiler_execution_authenticated: false`
- `quality_gate_verified: false`
- `weight_write_authority: false`
- `full_model_graph_verified: false`
- `accepted_for_activation: false`
- `production_eligible: false`
- `promotion: false`

The binding commits to owner, policy, session, envelope, fixed graph, source
implementation and candidate. The implementation digest covers the six listed
profile/session source fragments only, not the complete dependency closure or
runtime executable; `implementation_hash_scope` records that boundary. Its digest
is metadata. It is not a serialized
`SessionAuthority`, model artifact, journal, mutation grant or executable
permit. A compatible future route must obtain its own server-created
authority; it cannot trust this JSON receipt as one.

## Validation scope

Sibling tests exercise the exact subnormal excess at the 1/5 boundary, signed
zero, nonfinite words, full 576-bit width, wrong count, preserved generic cap,
selection/graph/candidate contradictions, duplicate JSON, shape/dtype drift,
unverified storage and overlap/gap/header/trailing extents.

The retained-session test uses the real native safetensors parser and private
snapshot store. It checks foreign-owner denial, exact policy mismatch,
whole-snapshot corruption, and continued retained access after deleting the
workspace source. The MCP protocol test uses actual client/server transport,
opens the capsule through the public route, dispatches the new typed branch,
checks a separate native MCP owner, and freezes/thaws a configured filesystem
effect-owner fence. Synthetic originals always fail the fixed source pins;
there is no test-only source bypass. Neither test creates weight artifacts,
cohort journals, model forwards, gradients or optimizer updates.

Existing full runtime CI remains required in both feature configurations, with
process-isolated nextest. A fast path-filtered formatting/mapping job is only
an early source check; it is not a substitute for those gates. Root Cargo
manifest and lockfile bytes are preserved. Historical qualification records
retain their original source and executable identities.

## Remaining integration

The separately qualified research compiler and source/roundtrip transaction
remain isolated executables. This branch does not admit arbitrary compiler
execution, generate a model write plan or attach a retained capsule to their
publication owner. A next stage needs its own bounded server-owned compiler
budget, authenticated selected output publication, immutable original attempt
identity and integration with the canonical inverse owner before any roundtrip
can run.

Positive private-source admission, the three native compiled candidates' own
held scores and gates, complete encoder/normalization/state semantics, future
independent adoption evidence and task-value/NDU claims remain unestablished
here. The known Python candidate 2/3 internal gate result is not transferred
to unseen native compiler bytes. The absence of those executions is separate
from the implemented prepare-only route.
