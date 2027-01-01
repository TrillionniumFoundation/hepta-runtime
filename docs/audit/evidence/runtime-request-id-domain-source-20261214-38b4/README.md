# Request identifier domains: source review

This is a read-only semantic review of Runtime `0a18ffd0b057c145601a8f5b039cf58c6c723a5d`, the pinned Hepta `7e9761f656f1ebb271f60927faa6514afbc70fcd` path, and the native Worker/controller source at `c70309069c56a222cd08d1cea93c6a50d159deb7`.

The inner `response.request_id` is a service correlation identifier. The outer `report.request_sha256` binds the admitted Worker request, including its profile and catalogue. They have different input domains. A native service normally returns `r-<service digest>`; the Runtime's pending response uses `hia_<outer digest>`. Their equality is not a contract requirement.

The reviewed Rust and native c703 consumers authenticate the original outer request and job identity separately. JSON-RPC `id` is another independent correlation field. No actual identity confusion was established; adding a cross-layer equality assertion would reject legitimate responses.

The complete [source review](SOURCE_REVIEW.json) preserves the exact source identities, native production and consumer chain, all eleven tools, existing test-source observations and bounded maintenance recommendations. Its original bytes are unchanged:

- Size: 45,377 bytes.
- SHA-256: `4ab9692bd683922630d6e329be197d565ce31a58e62600bf5a7e91721ce1ccce`.
- Git blob: `8501e366fb196e859b7c9bed6663fc2463671318`.

No host process, Worker call, permission experiment or test was executed for this review. No functional source was changed. The active four-mode source ref was not advanced. Historical-owner observation against an actual upgraded Worker remains unqualified, and the previously retained failed owners and leases are unchanged.

Future maintenance can add an explicit legitimate `r-S != hia_R` fixture while retaining all outer identity and same-owner refusal controls. That suggestion is not a newly executed test or a new blocker finding.
