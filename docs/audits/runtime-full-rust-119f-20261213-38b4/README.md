# Original full Rust tests for Runtime 119f

The original local job `1a26f72cead-10ced-13986` completed successfully against Runtime **`119f8f8ee173f1142f689e028a717f79f25ab121`**, tree **`38effbc7aad12a68dc3f91df46e3b6e08ff20cab`**.

This evidence preserves the two original full Rust test commands, their complete logs, the source snapshot, preparation, exact driver and independent review. Its recorded status is **`LOCAL_ORIGINAL_RUST_TESTS_PASS_NOT_FULL_CI`**.

## Actual original results

| Configuration | Passed | Failed | Original skipped tests | Test phase | Command including compilation |
| --- | ---: | ---: | ---: | ---: | ---: |
| All features | 2,781 | 0 | 46 | 360.394 s | 1,296.987 s |
| No default features | 2,736 | 0 | 34 | 366.911 s | 1,254.930 s |

Both commands retained `--locked --all-targets`, `--test-threads 1`, `--retries 0` and `--no-fail-fast`. Rust 1.95.0 and nextest 0.9.137 were retained. The normal debug profiles and original ignored-test rules were unchanged. The total local attempt took 2,554.488 seconds within its original 9,000-second supervisor limit.

All **5,365** tracked source files matched before and after. The canonical source-map SHA-256 remained:

```text
c65c81cea09c40219892b5cd5f0e92585c1605779aa0360d8d5413d3dfbfbce5
```

The prior debug target cache was retained, with normal Cargo rebuilding changed inputs. The cache itself is not qualification. This attempt did not reuse a previous test outcome.

## Minimal preparation and fixture correction

The original 40ae attempt remains HOLD: 2,767 passed, 14 failed and 46 skipped under all features; the no-default command was not reached. Thirteen failures were Unix socket setup paths exceeding the platform path limit. One separate REA fixture exhausted the user quota on `/tmp` while writing its original 8,392,715-byte corpus.

The successor changes only the REA test helper's choice of a short configured temporary directory and the normal generated source mapping in the REA ledger. The helper retains its `/tmp` fallback for long paths. All 23 original tests, the 19-case corpus, hashes and assertions were preserved. The other thirteen test implementations were unchanged. The ledger still has 229 OPEN and zero qualified rows.

Preparation actually wrote, fsynced and read back the unchanged corpus in a new owned short directory on the task filesystem, and bound a 103-byte Unix socket. The probe was cleaned up. The complete preflight, exact patch, normal mapping delta and independent review are inside the archive. The original failure log and both its initial and corrected projections are retained there as well.

## Original records

- [report.json](report.json) is the unchanged original terminal report: 6,835 bytes, SHA-256 `ae0b45bf8410e7d4ca031269e7b40a8e5585de24eabd03328e64b4b80c7c931d`.
- [authoritative-status.json](authoritative-status.json) is the original process-status JSON text: succeeded, exit zero, no timeout, cancellation or automatic retry.
- [SUMMARY.json](SUMMARY.json) is a small explicit projection of that report.
- [FILES.json](FILES.json) inventories the 29 byte-preserved archive members.
- [MANIFEST.json](MANIFEST.json) records the archive and part identities.
- [original-driver.py](original-driver.py) is the exact driver used for the original attempt.
- [independent-review.json](independent-review.json) preserves the separate source review.
- [full-rust-119f-original-v2.tar.gz](full-rust-119f-original-v2.tar.gz) is the complete 505,244-byte archive, SHA-256 `2ca8a95519ea938632c48f505891fec0fe51f0300e5ab1567c936ac0489eff2a`.

The full command logs expand to 419,393 and 414,271 bytes. Their SHA-256 values are, respectively:

```text
98c779b669e1fa829498dab57a15d905e07c9f48073067c4b8957f7cf32bcdce
cf35fb1c96d123913c4b2cc0db63402da58dc5c941d9fc695b717302a5ebdee2
```

Archive container metadata is normalized; every included original file's bytes remain unchanged. Packaging did not rerun tests.

## Official gates retain their own source and outcome

[CI_SOURCE_BINDING.json](CI_SOURCE_BINDING.json) records the original official jobs as queued at the observation time. The exact-source and prospective jobs are 151072237094 and 151072237308 in run 49111542192. The immutable prospective commit `21099b0de22d51205f698b3b35edb93e67fb4010` has parents `388d6685cab454080ddbe18b1998600a28bb0060` and `119f8f8ee173f1142f689e028a717f79f25ab121`, and the same source tree as this local attempt. That Git relationship does not establish that the prospective CI job has executed.

Both original joint workflows retain the exact Hepta pin `7e9761f656f1ebb271f60927faa6514afbc70fcd`. No candidate source ref, workflow budget, cancellation or rerun was changed for this archive.

The successful original local 40ae / 7e MCP observation and the original 40ae full-Rust failure remain separately preserved in [the complete prior evidence bundle](https://github.com/TrillionniumFoundation/hepta-runtime/tree/fc12397baf6b0a33d326cc2f8cbcdb1e0cc7117c/docs/audits/hia-common-local-40ae-7e-20261213-38b4). This new receipt does not relabel that older source, qualify the entire GitHub workflow, establish whole-worker self-hosting or authorize a production deployment.
