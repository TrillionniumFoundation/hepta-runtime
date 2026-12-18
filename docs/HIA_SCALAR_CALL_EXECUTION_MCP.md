# Explicit scalar-call execution through the ordinary Runtime provider

The administrator may select `scalar_call_execution_profile` with the sole value
`scalar-call-loaded-execution-v1` in `hia_worker`. The selection uses the ordinary
Rust HIA provider, its existing durable process owner and the original twelve tool
inputs. No model argument selects this profile, a host, an interpreter, an
executable, an installation or a storage root.

## Exact selection and installation

Use an explicitly configured Linux **operator** host with its existing execution,
write and network permissions. The Runtime operator lane represents the configured
login's authority; it does not claim isolated command or path sandboxing. Selecting
this profile does not change the host mode or clear any policy. Isolated hosts and
any partial or complete helper, selfhost, hosted ARM, Typed workspace, complete
pipeline or native Worker release selection are refused.

Obtain the three pins from the final exact installed Hepta source, with the same
ordinary virtual environment used by the Worker:

```sh
/absolute/venv/bin/python -B -E -s -m hepta.hia_agent_worker \
  --scalar-call-execution-profile scalar-call-loaded-execution-v1 \
  --installation-manifest
```

Run this command from that installed source root. Copy its actual worker, backend
and catalog digests into the existing administrator fields. Add only:

```json
{
  "scalar_call_execution_profile": "scalar-call-loaded-execution-v1"
}
```

The selected backend binds the profile, complete worker source identity and actual
direct emitter identity. It is distinct from the actual direct implementation hash
retained in a native build receipt. A later source or SUPPORT change requires fresh
installation discovery. Development worker or backend pins are not transferable.

The launcher remains the fixed `-B -E -s -m hepta.hia_agent_worker` route and appends
one fixed profile option plus the original three expected installation pins.
Runtime neither sets nor clears any `HEPTA_HIA_*_MANIFEST` variable. The selected
Worker independently rejects any such environment key, including an empty value,
and any active native helper scope.

## Supported execution and proof

The finite Worker domain is primitive v8/v9 Core with two to four reachable,
single-block unsigned scalar/bool functions, one explicit export and acyclic calls.
It accepts canonical shared x86-64 ELF. The existing model limits, original context
and native execution budgets remain. Buffers, loops, recursion, trapping effects
and other targets are outside this profile.

Use ordinary discovery and the issued two-function example, then import Core,
verify Core admission, emit a shared image and verify that exact image and build
receipt with `validation_scalar_calls`. The existing independent proof method is
`independent_scalar_call_supplied_elf_validation`, checked by
`hepta.hia_safe_core.validate_safe_core_artifact`. Its original native selection
digest still represents no native helper bundle. Core admission does not prove
the machine image.

Evaluation and adoption return the selected `scalar_call_execution_profile`.
Rust requires the exact marker, preserves artifact/installation/request bindings,
and rejects a simultaneous selfhost execution marker. Emission itself remains
unexecuted and cannot supply an execution marker. Generation/epoch transitions,
same-key replay and original terminal retention keep their existing rules.

The Worker performs fresh independent proof and complete loaded-byte/ABI
observations inside each disposable execution child. Future lease invocation uses
the existing consumer API and fresh proof again; a retained receipt alone does not
authorize a future load. The operator profile is a bounded execution capability,
not a universal safety theorem or a production deployment assertion.

## Catalogue pairing and old-owner observation

The catalog that introduced this profile was
`ebe67b7bc4c853efd66c2e33a22a927ffd84b0779bc5d80fee450500fd82d106`.
Its twelve input schemas match the reviewed 4a5 catalog. That increment changed
only evaluate/adopt descriptions and output schemas. The later current `6b6800…`
catalog preserves this capability and adds the separate constrained Core
equivalence proof method to `hia_verify`. The full ebe catalog remains available
only for observation of an already admitted owner. The exact catalog bytes are compiled into
Runtime. Deploy's existing catalog generator reads those bytes and must regenerate
the HIA-only contract; it is not a second hand-edited schema.

Runtime, the final Hepta source, generated deployment contract and active
qualification source pin must advance as one reviewed pair. A new compiled catalog
cannot launch the old pinned 56e Worker. Existing CI runs remain evidence for their
original immutable pairs.

The old 4a5 catalog may observe its already admitted complete-source owners through
the closed retained-owner contract. The three earlier retained catalogs retain
their existing narrower rules. No retained catalog gains this new scalar-call
execution capability. An absent new field is omitted from serialization, preserving
old profile, request and process bytes.

The read-only effective configuration reports the selected enum while still marking
worker probing and installed-identity verification false. It exposes no paths or
digests and its retained result must equal the actual loaded policy projection.

## Qualification boundaries

The Rust source tests exercise real admission, frozen request reconstruction and
terminal binding with synthetic envelopes. They are not evidence of machine
execution or MCP transport. Qualification requires the repository's original locked
Rust gates in both feature configurations, the exact paired Hepta source/Worker
gates, and a genuine ordinary MCP run retaining original SSH owners, exact replay
and restart observations. All existing common-native and complete-producer gates
remain independently required.
