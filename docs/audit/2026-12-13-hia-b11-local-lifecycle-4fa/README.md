# Original local B11 lifecycle evidence

The original statuses are preserved separately: **v1 HOLD**, **v2 HOLD**, **v3 PASS**. No original operation was replayed or relabeled. Runtime source is `4fa469049b256c6e7be12107d37565fb1c340ab3`; Hepta source is `ac8d09cc80808d2e6bbbe22e47b9f6d0f0426db6`.

v1 rejected an ambient source bytecode cache before MCP startup. v2 performed actual HIA delivery and complete finite evaluation, then correctly rejected adoption with `E_HIA_BUDGET`. Its 59 client artifact reads after context creation consumed about 107.45 seconds; the original adoption owner was created 131.009 seconds after the comparison-context owner.

v3 retains the original **120000 ms** context budget. It executes the real worker proofs, evaluation, adoption, replay, retained leases and rollback before bulk client exports. Adoption was dispatched 21.489059727 seconds after the actual context creation clock, rollback at 25.204295000 seconds. The clock was read from the exact context through read-only SQLite; it was never reset or supplied as execution authority. There were zero client `hia_read` calls in the critical business phase. Every immutable export and original final-byte, live-RX, full-RAX, subject, process and source assertion completed before PASS.

The five distinct execution children produced 515 observations (256 baseline, 256 candidate, three leases), 2060 complete-RAX probes over four high-bit patterns, and 25 fresh execution proof obligations. Old and future lease generations were 1, 1, 0; arguments were 255, 128, 0. Same-owner adoption replay and released-lease refusal were retained. Unknown external costs remain unknown; this is no claim of positive net optimization benefit.

## Exact files and scope

`v2-original-report.json.gz.b64` and `v3-original-report.json.gz.b64` contain complete original JSON reports, including raw call responses and retained owner records, without normalization or redaction. They are base64-encoded deterministic gzip solely for transport. `reconstruct_original_reports.py` reconstructs the originals and checks their complete SHA256 values. The original v1 report is plain JSON. `INDEX.json` pins every file.

The extraction summary is observational. Its `obligation_statuses` values are null because it queried a non-existent convenience field; these are **not solver results**. The full original validation objects, exact queries and existing validator results are retained in the original reports. The count of 25 is the number of fresh execution obligations, separate from publication checks.

The tested v3 driver SHA256 is `62fccc1cb69776c989443a49136ccb7a8ef5cdd3b2bd4522bbd1b7efbbacab8c`. It uses the 4fa binary and original validators and has `source_harness_main_called=false`. The two-file successor `07924d0829d47ad5c2bc30ec4fda80b7415c4c81` incorporates the same corrected order and read-only clock observation into the official harness, but is a different source identity. Its 51 unit controls and mapping check passed. **These local results do not qualify the successor's GitHub-only complete harness or full CI.** The original gates remain required; no production configuration was modified.
