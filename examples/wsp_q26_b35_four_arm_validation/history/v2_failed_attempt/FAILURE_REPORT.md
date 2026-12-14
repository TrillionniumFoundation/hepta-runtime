# Retained v2 four-arm input-contract failure

The single authorized request for commit c199542b06a1f42f77947025592e186403ebe5fc ran as job 1a275b7d1b0-10ced-1a84b and exited 1. It failed at archive validation with "archive exact member set". All output is retained. There was no timeout, automatic retry, candidate construction, model prediction, hidden audit, LP or native call.

The child passed the current numerical-profile gate and loaded the two fixed checkpoint JSON files. It stopped before cached NPZ arrays were materialized. The five frozen input archives/checkpoints have identical SHA256 values before and after the attempt. Launcher wall time was 0.7466473230160773 seconds.

## Exact cause

The four-arm consumer incorrectly copied the on-disk evidence/ prefix into fourteen public WSP32 ZIP member names. The actual WSP32 producer writes HOST_TRANSPORT_*.json and science.* at archive root, and public scientific results under run/. ATTEMPT_CLAIM.json and the five private/ member names were already correct.

The true WSP32 archive contains exactly twenty regular files and no directory entries. Its whole identity remains 606632 bytes, SHA256 7d9aae3a76dea737754afde821223a12139b55b71aa7da8bbbee1f42ba63464a. Read-only recovery verified its full bytes, CRCs, and all twenty member sizes and hashes. Removing only the erroneous fourteen evidence/ prefixes gives exactly the observed set, and every previously frozen member size and hash is preserved.

The three c32 consumer lookups must change correspondingly to run/RESULTS.json, HOST_TRANSPORT_RECEIPT.json, and run/COMPLETE_FORWARD.json. This is a producer/consumer path-contract correction. The exact member-set equality must remain; there is no permission to ignore unknown entries or change any archive, tensor, numerical rule, candidate, metric, or resource budget.

WSP30's nineteen-member contract matches its real central directory and had already passed its full snapshot reader in this failed child. The frozen WSP35 twenty-member map exactly matches the earlier whole-archive and per-member verified ledger. The WSP32 path contract is the identified discrepancy.

## Retained evidence and next authorization boundary

The complete failure archive is private and contains nine members:
13247 bytes, SHA256 b8e1ed411501675aeffb36b4a6eeb82653f8f947ba5b7b15bf263afaf2df2831.
Every member CRC and SHA has been checked after recovery. Public receipts, profile comparison, logs, member identities and the metadata diagnosis are included here; the private runtime profile stays in the original archive.

The v2 failure and protocol remain immutable. Preparing a minimal v3 contract repair does not authorize a second scientific execution. A separate published protocol, source review and root GO are required for a new unique attempt and key. The thirty-nine earlier pure qualification checks are not repeated.
