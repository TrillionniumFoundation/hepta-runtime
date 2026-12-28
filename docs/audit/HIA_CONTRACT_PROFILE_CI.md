# HIA contract-profile CI coverage

The HIA helper workflow previously compiled its provider and catalog controls only
with the default build contract. An explicitly selected `c703-native-v1` build
could therefore change without that workflow testing its separate provider,
catalog, validation and source-binding behavior.

The workflow now runs six independent jobs:

| Build contract | Cargo feature selection |
| --- | --- |
| `default` | `--all-features` |
| `default` | `--no-default-features` |
| `c703-native-v1` | `--all-features` |
| `c703-native-v1` | `--no-default-features` |
| `native-collection-v1` | `--all-features` |
| `native-collection-v1` | `--no-default-features` |

Each job checks out and retains the original candidate commit and tree, uses
Rust 1.95.0 and cargo-nextest 0.9.137, checks formatting, runs the selected HIA
provider/catalog and native-job controls, then checks that tracked source has
not changed. Nextest provides the process isolation already used by the
repository's general CI. The filter includes the previous `hia_` selection and
the `native_jobs` / `native_job_` controls. It does not remove existing tests.

The per-job 45-minute outer limit remains unchanged. Test execution uses one
test thread, zero retries and no fail-fast; the matrix also does not fail fast.
A failing or timed-out job remains a failing qualification, including when
another mode succeeds. Logs, tool versions, the actual selected profile and
feature mode, and source identity are retained in mode-specific artifacts.

Pushes to `main` and the cross-host lifecycle candidate branches now run this
closed matrix as well as the previous branch and pull-request triggers.

Changes to the profile selector in `build.rs`, configuration, Cargo manifests
or the lockfile now also trigger this workflow. The checked-in matrix is
configuration, not evidence that its jobs have passed. Actual run IDs and
results must be read for the exact candidate before asserting closure.

This workflow covers helper/provider and catalog behavior. The full Runtime
CI, exact-source native worker business lifecycle, Hepta constructor/cold
closure and target-device validation retain their separate requirements.
