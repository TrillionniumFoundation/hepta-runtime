# Colab work-file budget source qualification

## Result and scope

The candidate patch is ready for review against **30ec7cd96657644d10e25d3169537df2b2299594**. It closes the source capability gap that made an allowed 166,029,852-byte public model download fail under the existing 128 MiB per-file cap. It adds an explicit, closed v2 profile with a 256 MiB work-file budget, while retaining the 128 MiB collected-artifact budget and 8 MiB process-output budget.

This is an offline source change and Linux-native qualification. No installed release, account profile, selected release registry, cloud resource policy, or cloud task was changed. The existing deployment does not yet provide this new profile. The original queued Kaggle task retains its original identity and source.

## Exact deliverables

- Patch: `colab-work-file-budget.patch`
- Patch SHA-256: `4573ada62c1667239704f145f1cc9e8cfba83dbc346c84971f7758f3e80dab82`
- Changed path and byte manifest: `patch_manifest.json`
- Full native test logs/results: `validation.json`, SHA-256 `52860244fe529feb7f5284b01e9d1c5d5f62b95d22b179f02a0d27859e3271e2`
- Native terminal receipt: `native_status.json`
- Test/source binding: `test_source_binding.json`, SHA-256 `e9070df8103283bc6ce66679ae83ca39282d0bf029247ddbbda78b0f59fdaf6f`
- Test input archive: `test_payload.json`; decoded compressed archive SHA-256 `5ef3661dc4bd331dfeacbcf7463530dc93200d112491fd51f3bc462bc4c166ce`

There are 12 changed paths, including five production Python files, three test files, one golden legacy fixture, two README files, and SOURCE-MANIFEST.json. The patch applies cleanly to the retrieved fixed baseline. All 37 production/test Python and relevant fixture files in the native bundle match the reviewed local files byte for byte.

## Contract changes

The new selector is `research-3600s-128m-artifact-256m-work-v2`, with resource schema `hepta-colab-resource-v2`. Both prior selectors retain their v1 schema, exact canonical contract bytes, SHA-256 values, numeric limits, and profile serialization. The optional final dataclass field `max_work_file_bytes` is omitted from serialization when absent, retaining the old profile fingerprint, ledger profile JSON, and fixed-runner payload SHA.

The router accepts the new selector through its closed allowlist, readiness, allocation, bind, and run paths. It has no free-form work-file override. The adapter persists the new contract before allocation, checks the bound contract and profile identity before execution, and propagates the field only for an explicit profile.

The remote runner checks all known payload fields before creating a remote claim. Byte values must be exact integers: booleans, floats, null explicit work values, unknown fields, excess caps, and work limits smaller than artifact limits are rejected. The effective work-file limit falls back to the old artifact limit when the field is absent. The existing artifact size validation and output validation remain independent. RLIMIT_FSIZE governs individual work files; this is not an aggregate disk, memory, or network budget.

The patch also contains the previously qualified two-line argv wrapper fix: it removes the wrapper argument and then executes the original script with the user's legitimate arguments preserved. Unknown user flags still fail through the actual child's argparse path.

## Native validation

Host: desktop, Linux, Python 3.12.3. Job: `1a275441902-10ced-19e9f`.

Task directory: `/home/qian-qi/HeptaRuntimeTasks/pft-r7-workfile-tests-5ef3661dc4bd-v1`.

The job is terminal **succeeded**, exit code **0**, not timed out; terminal publication is confirmed. No cloud allocation occurred.

| Group | Tests | Exit | Elapsed seconds |
|---|---:|---:|---:|
| Baseline Colab | 79 | 0 | 100.892 |
| Baseline router | 53 | 0 | 120.597 |
| Candidate Colab | 94 | 0 | 42.646 |
| Candidate router | 57 | 0 | 38.439 |

All **283 test executions** passed: baseline **132/132**, candidate **151/151**. The timing is test-suite wall time, not a performance comparison.

New resource tests use actual child processes and sparse files rather than allocating model-sized content. They verify the exact 166,029,852-byte model size under a 256 MiB work limit; rejection of that same file as an artifact above 128 MiB; continued failure under both old 32 MiB and 128 MiB work-file limits; and enforcement beyond 256 MiB. They also cover strict types, malformed/unknown schema and SHA, invalid fields before remote claim, old profile fingerprints and canonical ledger bytes, durable pre-allocation intent, changed-profile same-key refusal, actual bind/scoped verification, and old installed readiness refusing the new selector.

The final metadata check found a pre-existing baseline SOURCE-MANIFEST mismatch for the unchanged `router/test_hepta_compute.py`: the manifest said 46,390 bytes / d02a3f..., but fixed Git source is 47,504 bytes / `95115d35f414426cd5f99b18bf48c94700496cfbeeea67c33001d26c3acfb047`. Only its current published manifest metadata was corrected; accepted-release and initial-publication history and the test source were preserved. README and manifest changes after test-bundle creation do not alter any tested executable or fixture bytes.

## Remaining release boundary

This qualifies the Python source contract and its offline regression/resource behavior. It does not claim a full Rust/release qualification, approved release installation, provider acceptance of a deployed v2 profile, successful CUDA science, or completion of the original queued Kaggle computation. A future deployment must follow the existing approved release-selection and profile-admission process; historical jobs must remain bound to their original release.
