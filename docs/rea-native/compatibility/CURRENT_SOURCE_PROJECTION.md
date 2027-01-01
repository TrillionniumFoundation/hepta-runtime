# Current REA source identities with the original discovery preserved

Runtime source 98a71acae3f0b0aa2499ee3497332732828aaf5f passed its 3,016 Rust
tests and then failed the original frozen local mapping check. The stored
ledger described request_results.rs before the finite selfhost_module retained
DTO projection. The original file was 51,287 bytes; the selected source was
51,822 bytes. Only that source row's length and digest and the aggregate source
manifest digest differed. All 229 tool rows, their scopes, required gates,
dependency observations and qualification values were unchanged.

The entire original discovery directory, including LEDGER.json,
ENVIRONMENT.json, stdout/stderr, command receipts and SOURCE_MANIFEST.json,
remains byte-identical. Its historical PASS remains an observation of its own
source. The old CI failure and the separately reproduced exit 2 are retained.

## Separate outputs

scripts/refresh_rea_local_source_projection.py calls the existing
rea_compatibility_ledger.assemble_ledger and check_mapping implementations.
It pins the complete original checker, capture checker, original ledger,
environment, capability map and immutable input manifest before loading them.
The original capture checker reads the original stdout and full inline value;
the probe is not executed again.

The new producer admits only changes to the bytes and SHA-256 of the same
373 ordered source paths and their aggregate digest. Every other JSON value
must remain identical under a type-sensitive comparison. Missing or aliased
source paths, tool/scope/gate changes, false-to-zero changes and qualification
promotion are refused. A qualification index is outside this limited source
projection and requires a separately reviewed workflow.

The outputs are:

- REA_6_8_0_CURRENT_SOURCE_LEDGER.json: the complete 229-tool mapping with current source identities.
- REA_6_8_0_CURRENT_SOURCE_RELATION.json: the original input identities and exact changed source rows.

Both files are generated; neither is an execution receipt. The original
mapping checker still validates the complete new ledger. Its strict
--require-parity mode must continue to return 3: 229 OPEN, zero qualified.
The generator does not authenticate raw upstream references again.

## Regenerate and check

From a selected checkout after the source edit:

~~~sh
python3 -B scripts/refresh_rea_local_source_projection.py --write
python3 -B scripts/refresh_rea_local_source_projection.py
python3 -B scripts/rea_compatibility_ledger.py check-mapping \
  --environment docs/qualification/rea-original-discovery-20261225/ENVIRONMENT.json \
  --ledger docs/rea-native/compatibility/REA_6_8_0_CURRENT_SOURCE_LEDGER.json
~~~

The original 29 ledger integrity controls, nine original capture controls,
and the complete mapping checker remain required. The new five-method
projection suite adds controls for source-domain omissions, type confusion,
immutable input tampering and unintended qualification changes.

This candidate's generation and five new controls are pending actual
execution. Workflows must not select it until the two complete outputs have
been generated and checked. No current operation, native Worker or release
qualification is claimed by this source-only follow-up.
