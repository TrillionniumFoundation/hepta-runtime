# Original Runtime 40ae / Hepta 7e local interface evidence

This immutable bundle preserves the original local MCP observation against Runtime `40ae83582389a2879a5c0d8299819a2046021a4e` (tree `724c6bfa6ef32a6060a0de22ef32587f5b4b264a`) and Hepta `7e9761f656f1ebb271f60927faa6514afbc70fcd` (tree `79ab2458cdaed38d9da9e82bf6454c5ec4ad0eca`). Its authoritative original job is `1a26f33c2c7-10ced-1356a`, which completed with exit code zero.

Start with [SUMMARY.final.json](SUMMARY.final.json). The complete original JSON, all listed output artifacts, the original attempts, source controls, component preparation records and operation ownership records can be reconstructed from the 45 verified archive parts.

## Observed result and scope

| Observation | Original result | Scope |
| --- | --- | --- |
| Local public MCP interface | PASS | Actual Rust MCP stdio and existing localhost OpenSSH authentication; an isolated development configuration |
| Native leaf lifecycle | PASS | Evaluate, adopt, durable replay, held lease across rollback, future lease, release and post-release refusal |
| Actual leaf execution children | Five distinct processes | 515 observations, 2,060 full-RAX probe values and 25 fresh execution proof obligations |
| ARM object and supplied-object proof cases | All 16 scenes passed | Two targets and five families; eight original proof-owner/child pairs and 40 original proof obligations |
| Physical ARM target execution | Zero calls in this observation | Object/proof delivery here does not establish target-device execution |
| Installed package inspection | PASS | Actual source distribution and wheel construction with the exact closed 161-resource inventory |
| Whole worker self-hosting, universal language safety, net optimization benefit, production deployment | Not established | No such qualification is inferred from this bounded observation |

The local driver did **not** call the source harness's GitHub-hosted-only main. It did not claim or synthesize a GitHub-hosted environment. Its own source is retained in `original-attempts-and-controls.tar.gz`, together with the earlier HOLD attempt. The Rust binary remains attributed to its actual earlier development build; the exact binary SHA and equal production build inputs are recorded under `binary_provenance` in the summary. This bundle does not call it an original build of a later commit.

The leaf context retained its original 120,000 ms budget. Adoption was dispatched about 17.03 seconds after the worker context's creation and observed at about 18.60 seconds; rollback was dispatched at about 20.20 seconds and observed at about 21.40 seconds. Client artifact export followed the business operations. Worker proof, identity, claim, cost and compare-and-swap admission remained prerequisites of adoption. The original receipts and business timing are retained.

The metric was artifact bytes and the observed outcome was **unchanged**. External model and discovery costs remain unknown, and the cost ledger explicitly has `full_search_cost_complete=false` and `net_optimization_benefit_proved=false`. The observation is not a performance superiority or complete search-cost result.

## Proof records

[leaf-execution-runs.json](leaf-execution-runs.json) records the five actual child processes. Each ran five fresh obligations with the original `result` / `expected` sequence `sat, unsat, unsat, unsat, unsat`. It also records full-RAX behavior and the exact loaded/sealed executable bytes and mappings.

[arm-proof-obligations.json](arm-proof-obligations.json) records eight original supplied-object proof pairs, each with the same five-result sequence. The original owner report, child report, exact SMT bytes and hashes were read back. Extraction did not rerun solvers or execute an ARM object. The ARM proof budget remained 15,000 ms; ARM contexts remained 60,000 ms.

The initial `SUMMARY.json` and compressed `arm-scenes.json` are retained unchanged. Their initial convenience projection did not extract the nested proof-owner obligations. `SUMMARY.final.json` explicitly refers to `arm-proof-obligations.json` for the actual obligation results. An empty convenience projection is not evidence of zero obligations or a solver result.

## Original full Rust attempt is separately retained

The later full Rust attempt against the same Runtime source, job `1a26f435737-10ced-13669`, remained **HOLD**. Its all-features command ran 2,781 tests: 2,767 passed, 14 failed and 46 retained their original skipped status. The no-default-features command did not run after that failure.

Thirteen failures were Unix socket setup paths exceeding `SUN_LEN` under the long private temporary directory. The separate REA fixture failed while writing its original 8,392,715-byte input into the quota-limited `/tmp` filesystem. The original test input, hashes and assertions were not reduced.

- [full-rust-original-v1-report.json](full-rust-original-v1-report.json): original HOLD report.
- [full-rust-original-v1.log.gz](full-rust-original-v1.log.gz): lossless original 444,469-byte command log.
- [full-rust-original-v1-panics.json](full-rust-original-v1-panics.json): actual panic projection, with 18 panic records for 14 top-level failed tests; helper processes account for the additional records.
- [full-rust-original-v1-failures.json](full-rust-original-v1-failures.json): retained initial extraction whose empty `failure_blocks` reflected its incorrect section matcher, not an absence of failures.

The separate test-fixture successor is [Runtime 119f8f8e](https://github.com/TrillionniumFoundation/hepta-runtime/commit/119f8f8ee173f1142f689e028a717f79f25ab121), tracked by [PR 462](https://github.com/TrillionniumFoundation/hepta-runtime/pull/462). Its helper and normal ledger changes, new full-test attempt and its own original official gates retain their own source identities. They do not rewrite the original HOLD report or this MCP observation.

## Official workflow observations

[OFFICIAL_WORKFLOW_SNAPSHOT.json](OFFICIAL_WORKFLOW_SNAPSHOT.json) is a time-stamped API observation for the original 40ae source. At that recorded point the helper, common and audited integration workflows were successful; the original full CI and hygiene workflows were cancelled following the normal branch update. This audit made no manual workflow cancellation or rerun request.

The retained helper log independently shows 94 passed, zero failed and zero ignored under each of its two feature configurations, with checkout and post-test source checks for 40ae. Workflow status, actual artifact/source review and this local observation are separate records. The later 119f workflows do not inherit the old source's qualification.

## Restore exact original bytes

`PUBLIC_MANIFEST.json` contains every archive, part, size and SHA-256. `TRANSFER_INDEX.json` retains the original transfer preparation. `PUBLISHED_FILES.json` records the published file identities, including the added original full-Rust records and the helper log.

Run with Python 3.11 or newer from this directory, choosing a new output directory with sufficient free space:

```sh
python3 RESTORE.py /path/to/new/restore-directory --report
```

The script verifies every small manifest file, every part, ordering and offsets, each reconstructed archive and, with `--report`, the expanded original JSON. It does not extract tar archives or execute any artifact. Omitting `--report` reconstructs the archives without expanding the large JSON.

The authoritative expanded report is exactly **122,123,242 bytes**, SHA-256:

```text
3d25348725923a15599fdd03a21b424d9cf191d363ae66024402e2fc936e552c
```

Its original gzip is exactly **8,616,982 bytes**, SHA-256:

```text
c8cc562c0b6974368df12159d99b6f2a1a98257931be8b485df77763115673c4
```

The output-artifacts archive preserves the listed original files separately from that report. The ownership inventory preserves original operation records; its record count is not a claim that every record is a successful terminal launch. No original report state was changed during packaging.
