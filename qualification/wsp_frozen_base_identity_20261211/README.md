# Frozen-base identity closure

The mutable adapter hash alone did not identify the full Laya model. Schema v2 adds a mandatory SHA256 of the complete frozen base, separately from encoder/tokenizer/configuration, state, decoder, and objective identities.

The existing complete-object bindings carry it through snapshots, basis validation and receipts, evaluation intents, forward-cache and optimizer tokens, exact predecessor rollback, and recovery. Adapter transitions reject a candidate with a different base. A fresh owner with identical adapter bytes but a different base rejects old derivative tokens, predecessor plans, validated bases and compiled edits.

The host's full-file evidence identifies the actual 643,835,514-byte base. This is an identity and transaction fix, not a claim that the isolated owner reads or stores the base, that the live loader has been changed, or that scientific evaluation has passed. Host-side content verification and complete token/input/program/numerical provenance remain necessary.

The two previous qualification commits and their schema-v1 logs remain historical evidence. The added mandatory field has no serde default; legacy manifests are rejected. The new evidence directory records only new-schema executions.

## Executed verification

Rust 1.95.0 passed 11 owner tests and 10 basis tests, including four new base-identity cases. Exact-rational fixture verification, both runtime library feature checks, owner/basis all-target Clippy and native library Clippy passed; all Clippy commands used `-D warnings`. The logs and command records here describe schema v2 only.
