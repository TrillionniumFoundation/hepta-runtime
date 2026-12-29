# Native Worker installer compatibility boundary

This offline Linux x86-64 check rebuilds the archived installer and submits
the actual current source, cold report, compiler image and private 31-member
collection to it. It expects a refusal. A successful command here means
the historical producer and its negative controls were reproduced. No new
native installation or native-worker-install.v1 receipt was observed.

## Reproduce

Use the exact inputs in [the store component check](HIA_HOSTED_RECEIPT_V2.md),
including the local package variant and a successful independent PAIR
directory. ARCHIVE is a clean, trusted Hepta checkout at
`33c3a026adbe7e2c163dce1897e73e898da5aade`. SOURCE is a clean checkout at
`a1cba585fe93d51a3e2c8131bbfc5f362cd1b52b`. These source inputs and the
operator-supplied cold report must be independently trusted. Keep all
outputs under a new private directory disjoint from the source and package.
The test reads existing files and creates a new private trial. It never
edits an installed Worker, uses a network connection or changes a runtime
profile.

COMPILER is the 628,650-byte standalone HIA compiler used by the store
component check. B3 is the 628,108-byte flat compiler image from the
current approved cold report, SHA-256
`b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96`.
COLD_SHA is the digest of that complete report. Use an interpreter with
Linux fcntl file seals. The optional mechanical fixture suite needs GNU
as and ld, the Python dependencies of the archived authoring package and
about 90 MiB for its private output.

```bash
set -eu
umask 077
"$SEAL_PYTHON" -IB tests/check_hia_worker_install_protocol.py \
  --archive "$ARCHIVE" --source "$SOURCE" --compiler "$COMPILER" --b3 "$B3" \
  --cold "$COLD" --cold-sha256 "$COLD_SHA" \
  --package "$PAIR/test.hiapack" --output "$TRIAL" --fixture-checks
```

## What is measured

1. The standalone compiler assembles the archived three-file compiler
   bootstrap. Three native generations agree on both the historical flat
   compiler and source builder. The native packers produce the Worker
   installation owner, runner, capture utility, entry and binder. The
   binder patches exactly four 32-byte pins. The final installer must
   match the earlier measured 371,273-byte binary with digest
   `3a75ab154c53dee228eda0f29fd77a62ec507ed2dd3e0338733b28be99827f4a`.
2. An actual native source-worker-install-bind executable serializes
   the four current identity hashes. That result is a formatting check
   only. Five incomplete frames separately exercise missing profile,
   entry, capsule, descriptor and original receipt inputs. Each must
   return 16 with no output. No identity-only response can authorize a
   Worker.
3. The optional CLI suite uses its own mechanical owner. The original
   fixture expects HIAWOP01 on its fresh case. The archival protocol
   declaration publishes only 03, and the actual bytes at the option
   offset are HIAWOP03. The local fixture copy changes that one exact
   expectation, checks the resulting script digest, and retains all
   other assertions. It requires 60 distinct passing cases. The original
   checkout is never edited. The mechanical owner plays no part in
   the real installer trial.
4. The historical command receives the actual current 2,198-file cold
   source set, the current compiler, and the 31-member package. The
   observer requires status 65, empty stdout and stderr, and no published
   private Worker. The command has no runtime config or artifact roots.
   This outcome does not localize a unique cause inside the native command.

## Remaining inputs

The historical profile depends on 18 separate executables and a scheduler
and artifact helper bundle. The archived protocol declares 45 helpers and
145 records. The launcher separately lists 172 auxiliary products. Counts
can overlap. The current hosted package and launcher/verifier pair alone
cannot supply those dependencies. The current checkout also omits 24
files with the historical worker_install prefix and adds hia_slot_status
to the catalog. A future native adaptation must bind current semantics
across the complete profile, descriptor, capsule and entry, and earn the
receipt from the real installation owner. Copying an earlier receipt or
changing the catalog hash would not establish that compatibility.
