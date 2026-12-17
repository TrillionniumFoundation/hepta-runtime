# Experimental module-built object producer

This independent experimental branch adds one optional administrator field:
`hia_worker.selfhost_module_profile = "module-built-classic-object-development-v1"`.
It forwards that exact value to the standard installed Hepta worker together
with the existing paired compiler manifest path and digest. The new field is
part of the serialized profile and therefore of the existing profile, worker
request and durable process request identities. An omitted field serializes
exactly as before. Public MCP tool arguments cannot select it.

The associated Hepta implementation is retained at
`99e2d1f2164d5f29102ecfdd7af189ed4acf6976`. Its R5 evidence covers a new
16-call native installation and 20 local standard-worker processes. The
catalog remains the current 12-tool contract with SHA-256
`96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771`.

This selection is development-only, Linux x86-64, Core v8, and object-only.
Its compiler cold report is null. It does not satisfy or replace the ordinary
cold build gate, select a default, or grant native execution. Native helper,
ARM, Typed, Worker release, shared-delivery and execution selections are
excluded. The alternate c703 contract does not admit this profile.

The five new Rust controls check omission, exact argv and request binding,
unknown/missing/mixed selections, public-argument injection, and terminal
report binding. The independent workflow also runs the existing HIA provider
tests in both feature modes, preserves complete logs and source identities,
and requires all outcomes including formatting. It is a selected experimental
gate, not the full Runtime release gate. Rust MCP/SSH execution remains a
separate pending observation until its actual request, transport and worker
receipts are retained.

The first Mac request for this work only queried source/tool locations. It
returned launch-unknown, and observation of that original job did not establish
a terminal outcome. No Mac formatting or qualification result is claimed from
that request; it is not replayed under a replacement key.
