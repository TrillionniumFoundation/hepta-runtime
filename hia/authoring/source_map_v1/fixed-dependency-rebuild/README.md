# Fixed Hepta dependency reproduction proof

The three pure source-map components were rebuilt with Hepta commit `09b54a915d22d268cb8912600b91783923da9c87` files and the unchanged explicit development B3 compiler `6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3`.

All three native images are byte-identical to the previously qualified mappings, content and query images. The existing corpus qualification results were not modified or rerun. The original compile_stage guard, disposable native runner, budgets and identity assertions were preserved.

The original checkout had one additional line in hia_selfhost_contract.py SOURCE_FILES: `tests/test_hia_native_release_dependencies_current.py`. The other three imported build helpers exactly match the fixed GitHub commit. BUILD_HELPER_AUDIT.json records both full identities and the exact 61-byte diff. The successful reconstruction uses the unmodified official contract instead.

The complete minimal overlay contains 49 pinned files: the 45 authoring/VM inputs, three additional imported build helpers, and the non-imported hia_selfhost_child.py runner. The fourth imported helper, hia_selfhost_limits.py, was already among the 45. The child runner is identical to the previously qualified runner: 7375 bytes, Git blob `3669c64d3262b24cf82ca85fedd6d934876da2da`, SHA-256 `da86d7cb653761cc308feee8581e9e9536db8beb990bab32ecf3e51ce92f3b10`.

BUILD.json binds all three actual compiler observations. OFFICIAL_INPUTS.json binds the full overlay. Native component BUILD.json files carry individual receipts. JOB.json records the successful authoritative terminal job. ATTEMPTS.json preserves the retired unknown launch and the earlier missing-file failure without promoting them to successful observations.

The recorded rebuild.py and COMPONENTS.json preserve the exact private fixture paths used by this observation. Portable component build scripts continue to accept explicit checkout/compiler/input/output paths; these receipts provide evidence for the fixed-commit dependency claim.
