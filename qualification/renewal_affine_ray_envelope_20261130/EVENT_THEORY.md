# Native finite-alpha event partitions

This isolated research module turns the opaque necessary candidate windows from
the existing common-alpha core into an exact partition shared across states.
It performs integer key arithmetic, without any policy DP, model read,
parameter change, neural gradient or actual candidate selection.

For a parent represented domain [L,R], each action has either no necessary
window or a closed window [l,h]. Events are insertion at l when l>L and removal
at h+1 when h<R. Sort the unique event keys together with L and R+1. Consecutive
keys define closed cells [e_i,e_(i+1)-1]. Membership is constant throughout each
cell. R<=the binary64 +1 key, so R+1 is representable in u64. Numerical -0 is
canonicalized to the +0 key by the existing AlphaDomain type.

Initial masks are exact membership at L. At every later boundary all events
are applied before checking the affected rows. Thus removal of one action
and addition of another at the same key never exposes a false empty transient.
The first cell and every changed row must remain nonempty. Unchanged rows
remain nonempty by induction. Cells are ordered, disjoint and cover the whole
parent domain; the last upper endpoint is exactly R.

The public entry accepts six opaque CandidateWindow slots per state. Every
legal action must supply its candidate, even when its necessary window is
empty; an illegal action must be None. The original state hash, algorithm hash,
domain, legal mask and action index agree across each row. These checks prevent
mixing a candidate for a different action or state. CandidateWindow and the
returned plan have no deserializer. A content hash is not source authority.

The construction remains conditional on the predecessor's scoring, legal-mask,
tie and numeric premises. It does not authenticate a common model's endpoints
across different states. Nonempty necessary action masks do not prove that a
single actual head can realize every selected action. All model-source, numeric,
common-head feasibility, pruning, mutation and adoption authority flags remain
false. No upper DP or global optimality is produced by this partition alone.

Successful output is bounded to 8 MiB of serialized JSON. This is an acceptance
cap, not a bound on every temporary allocation during serialization. Independent
hard ceilings bound rows (65536), changes (786432) and cells (786433); callers
can choose smaller limits. The existing Work deadline is checked throughout.
Any error returns no plan. Attempt counters retain work already attempted.
The completed-plan count is updated only after the last fallible check.

## Qualification scope

Exactly four new manufactured controls cover complete small-domain membership,
simultaneous switches and the binary64 +1 boundary, empty gaps/mixed identities/
caps, and wiring to the existing opaque native candidate builder. No old scalar
or joint numerical control is rerun. The one public synthetic candidate-builder
fixture creates numerical envelopes; it does not read a checkpoint or evaluate
a model.

The old Python algorithm and its completed original-world certificate remain
separate evidence. This Rust port is not an execution of those original worlds,
nor a port of the incremental DP kernel. A later native integration must bind
real graph/model/numeric sources, use the exact original ordered arithmetic,
retain every cell and certify the complete cover before claiming an optimum.
