# Native HIA exit-witness author

The optional `hia_worker.exit_witness_encoder` selection lets the original Runtime job supervisor use a source-built HIA worker-prepare capsule to author terminal witness bytes. The supervisor owns the actual process, raw exit receipt, filesystem synchronization and publication. Its independent check consumes the HIA output before publishing those exact bytes.

## Selection

This selection requires the Linux operator native Worker release route, including the original worker release manifest, its digest, the release ledger configuration and its digest. It is not a default worker switch or a selection for a Python-only or modular compiler worker. The complete native Worker release has its own installation, invocation and recovery gates.

The selection is a closed object:

| Field | Required value |
| --- | --- |
| `profile` | `worker-prepare-exit-witness-v1` |
| `executable` | An absolute canonical path to the source-built worker-prepare capsule |
| `sha256` | The exact 64-character lowercase SHA-256 of those executable bytes |

Obtain the capsule and its pin from the existing Hepta controller stateful qualification, which builds and tests the actual worker-prepare image. The file must be a regular executable owned by the operator or root, with one link, no group or other write permission, and no symlink in its path. It must be inside the host read policy and outside protected paths, mutable worker state and the original release journal. Caller-selected timeouts, another executable and fallback fields are rejected.

The selection participates in the existing prepared Worker profile, captured profile JSON, frozen owner and request identity. An already captured request cannot acquire a different witness author. An absent selection omits the new field from serialization and preserves the existing witness path.

## Original publication sequence

Before the workload, the supervisor captures the pinned standalone Linux x86-64 ELF into a kernel-sealed executable descriptor and holds its original source descriptor. After the workload ends:

1. Serialize the original terminal receipt and write `exit.json.tmp`.
2. Flush and synchronize that file, rename it to `exit.json`, and synchronize the original job directory.
3. Pass those exact persisted bytes, the original job ID and launch nonce to the HIA author using `HIAJWE01`.
4. Require complete bounded output, successful exit and cleanup of the actual child.
5. Independently check the witness against the original raw receipt bytes.
6. Publish the exact native output through the existing temporary-file, file-sync, rename and directory-sync path.

The witness establishes the preceding exit-file barrier. Its visibility does not prove that its own final directory synchronization completed.

## Budgets and failure

Image size is at most 8 MiB; the raw exit receipt is at most 1 MiB. Capture has a two-second budget. Each encode has one two-second budget for source rechecks, pipe transfer and execution, followed when needed by one one-second cleanup attempt. Output is bounded to 384 bytes. Any stderr, abnormal exit, incomplete input, changed source inode or bytes, missing seal, incorrect witness or expired deadline rejects publication.

Cleanup retains the actual child until signalling its original process group. Loss of wait ownership refuses without signalling a reusable PID. A serialized PID grants no authority. A cleanup failure does not restart its budget.

Author failure never causes synthesis of a replacement witness. An exit receipt without the matching witness remains an unconfirmed terminal publication, with automatic retry disabled. Original request evidence remains available.

## Verification and remaining owners

Adapter controls cover closed selection, immutable capture, same-byte inode replacement, raw-byte binding and real child pipe/cleanup failures. Their structural ELF fixtures are never executed; Python process fixtures do not qualify HIA.

The original four terminal-publication Rust tests remain required. A separate native integration gate must use the actual source-built HIA worker-prepare and original supervisor, covering ordinary and maximum receipt inputs, wrong pins, changed locators, abnormal or bounded-output failures, publication barriers, unchanged status observation and cleanup. Source controls alone qualify neither the native author nor the complete native Worker release.

This step transfers witness-byte authoring. Python retains independent checking and filesystem/process orchestration; Rust retains configuration, policy, transport and frozen-owner handling.
