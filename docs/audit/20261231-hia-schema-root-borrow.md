# Borrow immutable HIA schema roots

Every ordinary HIA input and output validation previously deep-cloned its entire
immutable catalog schema into a temporary `Value::Object`. The catalog already
owns that object through `Arc<JsonObject>`. The candidate borrows that existing
root and enters the same object-validation body, removing the redundant tree copy.

`check_with_catalog` retains its original depth, boolean-schema and invalid-schema
order before delegating an object. The extracted 4,523-byte object-validation body
is verbatim unchanged. Input registration, resource handling, serialized envelope
bounds, output registration and exact slot-count validation keep their original
order. Three sibling tests cover refusal ordering, depth/boolean/Unicode behavior
and immutable schema bytes/Arc identities across the declared catalogs.

## Frozen differential and measurement

The experiment uses exact `ee6104c5008e589a57405c9857360b9ac10e8391` source plus
the formatted candidate patch. The later `22e35749` base adds five Colab files;
its validator, Cargo and paired HIA inputs remain unchanged. Those concurrent
files are preserved in the candidate branch.

The fixed corpus has 1,908 inputs: 822 original input/output pairs and 264 declared
negative cases. Complete formatted error chains and accept/reject outcomes match
under ten current/retained views (19,080 comparisons) and the separate C703 view
(1,908 comparisons), with zero mismatches. Schema bytes, Arc identities, selector
refusals and capabilities remain unchanged.

Each profile uses the original frozen eight AB/BA pairs, sixteen timed batches,
one full warmup per variant, and ten corpus passes per batch. Rust 1.95.0 uses the
declared dev profile with optimization level 1, assertions and overflow checks.
All 32 timing rows are retained; there is no resampling or outlier removal.

| Profile | Timed validations | Median paired candidate/original CPU | Observed paired CPU range |
| --- | --- | --- | --- |
| Current | 305,280 | 0.33049267774649155 | 0.32316052066592327–0.3379130290660752 |
| C703 | 305,280 | 0.31475887291791843 | 0.31055223678114424–0.3896904379894569 |

These are pure in-process validator measurements on the fixed corpus. They do
not establish an end-to-end Worker/SSH/MCP improvement, generated-machine-code
performance, or completion of the cancelled audited-native workflow.

The [original plan](20261231-hia-schema-root-borrow/original-plan.json) retains its
pre-execution status and original bytes. The [measurement](20261231-hia-schema-root-borrow/measurement.json),
[independent review](20261231-hia-schema-root-borrow/independent-review.json),
[current rows](20261231-hia-schema-root-borrow/default-microbenchmark.csv) and
[C703 rows](20261231-hia-schema-root-borrow/c703-microbenchmark.csv) record the
subsequent actual observations separately. The original private input corpus is
not part of this public evidence directory.

## Integration and remaining gates

An auxiliary complete Runtime library-test build with Rust 1.95.0 reported all
54 selected `mcp::hia_contract::` tests passing in separate processes for
all-features. That is an original runner stdout observation. Its individual raw
test files remain on the original host, and its later no-default/C703 outcomes,
final source identity and overall owner terminal are still unknown after control
API timeouts. The available nextest 0.9.151 was not substituted for the required
0.9.137. The original job was not restarted. See the
[partial integration observation](20261231-hia-schema-root-borrow/auxiliary-integration.json).

The candidate is first published on its own `perf/` branch to run the repository's
unchanged exact-commit CI: Rust 1.95.0, nextest 0.9.137, both feature configurations,
check, Clippy, isolated tests, release build and existing shipped-binary/reference
gates. Its original 150-minute job limit remains unchanged. A new CI result is
separate from the auxiliary unknown owner and from all historical qualifications.
Main and installed services are not switched by this candidate publication.
