# Actual current service-helper qualification

The original job `1a288b231da-774e-4f8d` completed successfully on `ai395` with complete durable output and no stderr. Its exact Runtime subject is `bac6140772c2ac66360c20d4833d329631808400`, tree `d04c96a61cb7d55b09ce5aad879c8be7311e2b61`; its current compiler source is Hepta `03b2e88c5c4b512d72331cc9870909ef59ea5556`, tree `fba47fd1fb257411a68c8f3f0ae3f29716151ae4`.

The new named profile is `hia/native/current_service_helper_03b2e88c_g3.json`: 17,531 bytes, SHA256 `99d8834e0f1af4c937e4e9825ab96d4ce1be0f3584eb7540ab1ef132970a14b3`. These are the exact bytes emitted after the original native gates, including their original qualification Runtime and author identities. No provenance field was rewritten for this publication.

## Actual gates

| Gate | Result |
|---|---|
| Fresh D3 baseline using the same Runtime source | PASS, 60.804025365 seconds |
| Current G3 candidate collector | PASS, 571.774438622 seconds |
| Original actor and helper budgets | 600 seconds each, unchanged |
| Policy cases | 328 exact native cases |
| Original observations | 490 exact observations |
| Admission controls | 36 |
| Actual differentials and invalid requests | 12 and 4 |
| Cancellation and output-owner close | Original child gone; native return 130 |
| Fresh current module compiles | Eight, comprising five actor and three helper modules |
| Complete source terminal equality | Runtime 10,512 files; D3 2,580 files; current Hepta 3,867 files |

`RUN.json`, `BASELINE.json`, `QUALIFICATION.json`, the original collector stdout and the authoritative process status are retained here. The earlier `3f310` foreign-output-selection failure remains in its original evidence directory and was not relabeled.

The separate archival job `1a288c8bc89-774e-5083` succeeded with no native invocation. It captured 656 local run-evidence files totaling 181,416,946 logical bytes, rehashed every archived member and re-read the entire original evidence domain. The archive has 657 members including its manifest, 6,104,400 compressed bytes, and SHA256 `1ae635fd68dbe42539ec3b68000a367d5af5e316f70edb204c9167c4399a5163`. Its exact run scope excludes the redundant Runtime checkout and the separate external compiler/cold trees; complete source inventories and lineage pins are retained. `ARCHIVE_REPORT.json` records that boundary. Generation of this archive does not claim that a Library transfer has already completed.

## Ordinary integration boundary

All 38 profile construction inputs were checked byte-for-byte against integration `516ef261f7e1c064db66536582aad6f89b595744`. The ordinary current builder already accepts an explicit `--service-helper-image-profile native/current_service_helper_03b2e88c_g3.json`. Before it can consume this new file, a complete source-binding successor must admit it. At runtime the builder re-admits the compiler lineage, every construction input, every fresh member image and both complete stages against this profile.

This publishes an actual qualified component image identity. It does not transfer the `bac614` native result to another Runtime commit, activate an installed service, qualify the public route or generic SSH transport, cover Darwin, replace the ordinary 137-handler Rust router, or authorize removal of the old stack. The full ordinary build retains its own native gate. All old v1 profiles remain unchanged.
