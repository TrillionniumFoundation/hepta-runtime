# Historical environment identity after documentary deidentification

The seven host observations in the REA 6.8.0 environment document are historical
discovery records. They do not establish current host readiness or provider
qualification. Their original stdout digests remain unchanged.

Commit `d47af0debb9c5dc3d07f334aa21ee8c9697b5f41` deidentified 19 string fields
in that document. Sixteen occur inside five of the seven host observations.
Three occur in the separate selected-path record, which never had a stdout
digest. The resulting public JSON is a derived documentary representation, so
its serialization cannot be treated as the original stdout.

The `hepta.rea.compatibility-environment.derived.v2` schema records that
distinction explicitly. Its `documentary_provenance` field must equal the one
fixed contract in `scripts/rea_environment_provenance.py`; input documents
cannot supply different source pins or extend the replacement allowlist.

## Strict offline verification

The validator reads the original commit and blob, and the deidentification
commit and blob, from the selected repository's Git object store. It checks
Git object identities, original file sizes and SHA-256 digests, commit/path/blob
bindings, and the exact parent relationship. Replacement objects and lazy
network fetches are disabled.

It then applies the unchanged v1 validation to the original historical document:
the probe source pin, each host/job binding, all seven original stdout digests,
completed-output facts, and discovery-only scope must agree. These checks use
the complete observation representations in the actual pinned historical Git
object. They do not claim recovery of the original durable stdout files.

Only the fixed 19 existing string fields may change. Applying those replacements
to the original document must reproduce the complete deidentified Git document.
The current v2 document, after removing only `documentary_provenance` and restoring
the original schema identifier, must equal that document and its separately
named canonical representation digest. Host order, job identities, counts,
unrecognized fields, original stdout pins, and all other content remain bound.

Missing source objects or any mismatch fail the strict check. The v1 branch
continues to require its original stdout identities and never falls back to a
derived-digest check. Historical private strings stay in memory; errors contain
no old field values.

## Explicit source preparation

The validator performs no download. A separate preparation command fetches
only the fixed deidentification commit at depth 2, without tags, submodules,
branch updates, `FETCH_HEAD` writes, or automatic maintenance:

```sh
python3 -B scripts/rea_environment_provenance.py fetch-source
python3 -B tests/rea_environment_provenance_tests.py -v
python3 -B scripts/rea_compatibility_ledger.py check-mapping
```

CI supplies its existing read-only repository token through
`HEPTA_REA_SOURCE_TOKEN`. The command passes it only in the Git child environment
and captures Git output; it does not persist a credential or print it. The
selected checkout HEAD must remain unchanged. Without that explicit preparation
or already-present fixed objects, the offline check fails.

The source mapping's Rust baseline names the existing 73e revision. The current
ledger separately binds the exact validator, tests and mapped source bytes.
Historical source freezes, original stdout pins, and earlier failed qualification
receipts retain their original identities. Updating this documentary projection
does not requalify earlier operation evidence or close unrelated parity gaps.
