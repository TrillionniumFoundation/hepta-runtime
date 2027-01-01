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
must remain identical under a type-sensitive comparison. Missing, reordered
or duplicate names in that ordered JSON source domain, tool/scope/gate changes, false-to-zero changes and qualification
promotion are refused. A qualification index is outside this limited source
projection and requires a separately reviewed workflow. That absence is checked
at entry, before original mapping evaluation and at the final return boundary,
including after both completed output writes.

The same final boundary rechecks the producer bytes, all six frozen inputs,
the complete original mapping and the original read-only capture check. Full
retained stdout, stderr and process receipt bytes and the original probe source
are also pinned and reread; semantically unchanged receipt edits cannot reuse
the earlier observation. The frozen-input path check rejects symlink aliases;
this producer does not claim hardlink exclusion, inode custody or an atomic
filesystem snapshot. Mapped source paths retain the original checker's path
semantics.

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
and the complete mapping checker remain required. The new seven-method
projection suite adds controls for source-domain omissions, type confusion,
immutable input tampering and unintended qualification changes. Full-input
controls first execute a real positive projection, then mutate only the
required-absent index or retained capture bytes after a completed original
output write. The empty-index control also runs the unchanged original
consumer, proving that its refusal comes from this projection's absence
contract, not an invalid index schema or an unavailable consumer module.

## Actual source observation and CI use

On 2026-12-31, the complete source observation ran on an authorized Linux
x86-64 host using CPython 3.14.4. The unchanged 156e689 producer first passed
its original five controls. The two new late-mutation methods then produced
four precise failures against that same old producer (exit 1): each reached
the actual erroneous successful return after the valid empty index or retained
capture bytes changed. The old inputs, complete outputs, raw logs and failure
receipts are retained separately.

The fixed d4ccfa7 producer passed all seven controls, the unchanged 29 ledger
controls and nine capture controls. The original capture check passed. The
historical ledger still returned its original source-mapping mismatch (exit 2).
The two committed current files are the complete unchanged output bytes from
the actual producer, followed by its read-only recheck, normal mapping exit 0,
and strict parity exit 3 with 229 OPEN and zero qualified. They are recorded
under ee91ab0325fd27ea6fcaf03e915dac42b6a5e6ce; the source observation used the
reviewed helper at 6c41001f97c5e273259886b51624e004f461be54.

The ordinary exact-HEAD and prospective-merge CI lanes retain the original
ledger controls, capture controls and read-only original capture check. They
also run the complete new projection controls and verify the committed output
pair without writing it. The unchanged mapping checker preserves the exact
historical exit-2 diagnostic, then checks the current ledger normally and in
strict mode. Strict exit 3 is recorded as an OPEN parity gate, never as native
or provider parity. A final read-only producer check repeats the complete
source and retained-input boundary after these mapping observations. Missing
or stale committed outputs fail CI; CI does not regenerate them to obtain a
passing result.

This source observation is separate from the Rust build, native Worker and
release qualification. No current operation, native execution, provider
parity or release qualification is claimed by this source-only follow-up.
