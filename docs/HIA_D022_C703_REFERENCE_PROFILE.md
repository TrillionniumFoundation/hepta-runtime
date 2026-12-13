# Explicit c703 contract for the d022 native controller reference

This source line is a bounded protocol reference based on Runtime
`d022649c64b48fb2a43263faf90103a9a8957b94`. It retains that source's actual
controller manifest admission, sealed native images, five native job roles,
request preparation, transport, provider and durable job consumers. It is
separate from the default Runtime line's leaf and ARM integration.

## Build selection

`HEPTA_HIA_BUILD_CONTRACT_PROFILE=c703-native-v1 cargo +1.95.0 build --locked --release --bin hepta-runtime`
selects the exact c703 catalog while compiling. An absent variable or the literal
`default` preserves this source line's original d022 catalog. Empty, unknown and
non-Unicode values fail the build script. This is not a Cargo feature; selecting
all features does not select another contract.

| Build profile | Catalog SHA-256 |
| --- | --- |
| default (d022) | b6b8054ce46ae9ceac260e99a3d1beaf5d6c9343bc4c6e5d96281eedd3c3edfd |
| c703-native-v1 | 5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68 |

The eleven generated router descriptions and both schema validators consume the
same selected bytes. The only schema-language extension is the existing
`if/then/else` implementation needed by this catalog's selfhost result shape;
the unselected branch is inactive and unsupported keywords still fail closed.
The catalog is not a union of the two contracts.

## Actual controller entry

The existing `mcp --runtime-config FILE --hia-controller-manifest FILE
--hia-controller-sha256 SHA256` startup path remains intact. It validates the
complete manifest and role set, exact catalog bytes, image digests and format,
then seals admitted native bytes before serving requests. Native transport
continues to consume these pinned artifacts through the original submission,
observation, cancellation and launcher paths. Supplying a valid manifest hash
does not permit a catalog from another build profile.

No controller flag is ignored and no native role is replaced by a stub.
Controller, transport, provider, configuration, job owner and CLI production
files retain their d022 bytes and Git modes. Request/profile hashing, mutation
owner keys, artifact and response binding, limits, and the no-fallback native
transport rules remain their original definitions.

The legacy administrator profile still has no leaf, ARM or selfhost compiler
selection fields; its closed deserializer rejects them. A catalog's permitted
result shapes do not install or grant a backend or execution capability.
This reference does not implement the default Runtime line's missing native
controller integration, enable new tool parameters, or change any live service.

## Qualification ownership

The tests cover both exact catalogs, real Rust router metadata, workspace
format bounds, conditional result validation, mismatched catalog admission,
legacy profile rejection, and original v26 roles/seals and command-line pairing.
These are source and boundary controls. Actual initialize/ping, the frozen
1,050 ordinary plus 96 stream protocol cases, and a new compiled binary require
their own recorded results. The original 15/90-second protocol budgets and
four workers are not changed by this source.

Earlier d022, 45ce/f4b7 and native c703 observations keep their original source
and outcome. In particular, f4b7's unsupported-controller-argument failure is
not repaired retroactively. The historical beb253 fixed-binary gate, whole
Worker qualification, production deployment, compiler correctness and absolute
safety are not established by a build-contract selection.
