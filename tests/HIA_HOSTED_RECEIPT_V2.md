# Independent hosted Worker inventory and native store component checks

These Linux x86-64 tests run only in new private directories. They address the
difference between the 12-tool Python/SQLite Worker and the native install
contract in the Rust selector. Nothing here activates a Worker, dispatches a
business request, changes the current profile or edits a durable ledger.

## Inputs and scope

Use the [private collection driver](hia_collection_install.py), its companion
`hia_collection_prepare.py`, the original lifecycle observer and
`hia_selected_release_prepare.py` from this checkout. The reader checks their
source digests. Use a Python environment with the original Worker dependencies
and an independently identified package. All paths in the examples must be
canonical absolute paths. Use new private directories and a separate WORK
directory for disposable tests. Keep inventory.json private. It binds the
absolute installation location. A digest received with untrusted files cannot
establish their provenance.

The checks accept two exact HIASET01 inputs from Hepta
`a1cba585fe93d51a3e2c8131bbfc5f362cd1b52b`. They share 28 entries,
including the catalog, the helper manifests and all 12 Linux native helpers.

| Build | SHA-256 of the package | SHA-256 of the wheel |
| --- | --- | --- |
| Local | 007ddeb80b1f12747d409a8d3fbb46095522643b7bfc673e6e8c9899b4f7979f | 0c9d1ffc4dc7382622767f7fd9d96d1be7d9b2a8b5645981ac122ca5b714568b |
| Second machine | 85bf9508a12985db8f156507d16b27a7950079a6d20cbecfbcbc8e08ab174c77 | 69c127beb4155d07b388e2a46d8d5731bd82555b2d62c86edcd3c04229888ad5 |

Only the local package was measured in the v2 inventory trial. The collection
packer and installer are the original HIASET01 transport binaries. Use the
standalone HIA compiler, v3 source builder and flat native ledger with these
independently approved SHA-256 values.

| Input | SHA-256 |
| --- | --- |
| PACKER | 7f8435e4aba77cdb2b97c9a871e43ab9e964f6eb6a304caaf2b9b5f6da0eeded |
| INSTALLER | ec0ed37bda9d27dfdd483a5a0cb36e70559c2e3bc907e9edc166e48f9c89f295 |
| COMPILER | 763df38d867534620301c4581108d5c4cda7cda15d07e4475f306c50c6ea8d60 |
| BUILDER | 66a21421954541ebb16582ea24b36e67fcd0942173c177d7216a0a970c540cf1 |
| LEDGER | b8c912b75456ed0858f71c770cca7b4f1355d7f5236c7175080552602290d1c3 |

First materialize the a1cba58 version of the collection scripts in a private
directory. The checkout also supports the earlier d458514 release and its
unchanged scripts have different digests. Run the following from the repository
root with TRIAL set to an unused absolute path. Continue the subsequent commands
from inside TRIAL.

```bash
set -eu
umask 077
mkdir -m 700 "$TRIAL"
"$PYTHON" -IB tests/hia_collection_a1cba58.py --output "$TRIAL/tests"
for name in hia_selected_release_prepare.py hosted_receipt_v2.hepta hia_hosted_receipt_v2.py check_hia_hosted_receipt_v2.py hia_worker_store_pair.py
do
    cp "tests/$name" "$TRIAL/tests/"
done
cd "$TRIAL"
```

## Prepare and re-read the private certificate

```bash
set -eu
umask 077
"$PYTHON" -IB tests/hia_hosted_receipt_v2.py prepare \
  --root "$ROOT" --package "$PACKAGE" --packer "$PACKER" --installer "$INSTALLER" \
  --collection "$COLLECTION_SHA"
```

Record the resulting private_inventory_sha256 independently as EXPECTED.
Use the same Python interpreter for both steps. The check invokes the
installation-manifest path on the extracted package and checks the inventory
again. The Python environment, OS and trusted local directory ownership are
part of the trust boundary. No cryptographic signature or process isolation
is provided by these checks.

```bash
"$PYTHON" -IB tests/hia_hosted_receipt_v2.py verify \
  --root "$ROOT" --expected "$EXPECTED" --compiler "$COMPILER" \
  --builder "$BUILDER" --ledger "$LEDGER"
"$PYTHON" -IB tests/check_hia_hosted_receipt_v2.py \
  --work "$WORK" --root "$ROOT" --expected "$EXPECTED" \
  --compiler "$COMPILER" --builder "$BUILDER" --ledger "$LEDGER"
```

The verifier compares the standalone compiler's bytes with the v3 builder's
source echo and image in HIAREL01. The hosted observer checks all file types,
modes, digests and paths and compares the extracted wheel with its archive.
It runs native collection verification and attestation. The HIA reader
processes a 36,168-byte frame. The first eight bytes are the little-endian
`<3sBHBB` tuple with magic HD2, 29 package entries, 535 wheel entries,
12 helpers and zero activation flags. Two equal-sized lanes follow. Each
contains the SHA-256 of a canonical certificate and 564 SHA-256 values for
its individual file records. The first lane comes from the pinned certificate,
the second from a new observation. The HIA program checks length, header and
all lane bytes. It does not walk the filesystem or implement SHA-256.

The test also verifies that the original native v1 subject reader refuses
the hosted certificate. The in-memory test of the native ledger uses a
synthetic, non-authorizing local authority. It checks the actual collection
and inventory digests, no leases, a refused changed subject, and an unchanged
read-only observation. This gives no production lease or activation rights.

## Rebuild two native store components separately

Use a clean, trusted checkout of archived Hepta commit
`33c3a026adbe7e2c163dce1897e73e898da5aade` as ARCHIVE. The observer
executes build helpers from that checkout. Use an interpreter exposing Linux
file-seal constants in fcntl. The observed build used CPython 3.13.5 for
this step. PAIR must be a new directory outside ROOT.

```bash
"$SEAL_PYTHON" -IB tests/hia_worker_store_pair.py \
  --archive "$ARCHIVE" --root "$ROOT" --expected "$EXPECTED" \
  --compiler "$COMPILER" --builder "$BUILDER" --output "$PAIR"
```

This experiment assembles 12 historical HIA sources through both current
compiler routes. It checks the archived ELF adapter, relocation and embedded
capsule authority. A new collection appends the actual evaluate-full launcher
and current collection verifier to the 29 reviewed entries. It exercises
installation, attestation, exact repacking and sealed verification over the
open store directory descriptor. Changed adapter and collection digests are
negative controls.

The launcher is an archival component. It never runs a Worker in this test.
The capsule authority is executable code that checks a capsule. It cannot
stand in for the bound capsule, its inventory of role products or its trust
material. The original selected Worker still requires a compatible role
set, worker.json, evaluate-full-worker.json, evaluate-full-worker-capsule.bin,
hia-agent-worker and a genuine native-worker-install.v1 receipt. The new
collection is deliberately ineligible for selection. The Rust admission
contract and the original launch configuration remain unchanged.
