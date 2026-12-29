# Native HIA manifest producer for the hosted Worker

These Linux x86-64 tests generate a distinct HIAHMF02 request format and
HIAHMT02 table for the 12 helper images in the hosted Python Worker.
The build uses the current HIA compiler and the current sources at
`632c7a928a762b2de842fed56f4d658ad07ff675`. The archived authoring
library at `33c3a026adbe7e2c163dce1897e73e898da5aade` supplies the
HIA renderer and recipe format. No historical installation or Worker
identity is selected.

## Inputs

Create a private trial from this Runtime checkout. The checkout's default
`hia_collection_prepare.py` targets the earlier d458514 build. Run the
existing a1cba58 materializer to obtain the exact source checked here.
Its inventory contributes 28 independent non-wheel file digests. Use
a new absolute TRIAL path and run the remaining commands inside TRIAL.

```bash
set -eu
umask 077
mkdir -m 700 "$TRIAL"
"$PYTHON" -IB tests/hia_collection_a1cba58.py --output "$TRIAL/tests"
for name in check_hia_worker_role_inventory.py check_hia_hosted_manifest_v2.py check_hia_hosted_manifest_session.py
do
    cp "tests/$name" "$TRIAL/tests/"
done
cd "$TRIAL"
```

The producer deliberately requires exact
source, compiler, raw image, recipe table and child-manifest identities.
An upgrade of those inputs needs its own reviewed pins.

Use independently trusted, clean ARCHIVE and CURRENT Hepta checkouts at
the two revisions above. COMPILER is the standalone HIA compiler.
PACKER and INSTALLER are the original HIASET01 transport executables used
by the [store component test](HIA_HOSTED_RECEIPT_V2.md). Use canonical
absolute paths and fresh private output directories outside both trees.
These tests execute locally built code. Use a Linux development environment
with no production profile or live state.

| Input | SHA-256 |
| --- | --- |
| COMPILER | 763df38d867534620301c4581108d5c4cda7cda15d07e4475f306c50c6ea8d60 |
| PACKER | 7f8435e4aba77cdb2b97c9a871e43ab9e964f6eb6a304caaf2b9b5f6da0eeded |
| INSTALLER | ec0ed37bda9d27dfdd483a5a0cb36e70559c2e3bc907e9edc166e48f9c89f295 |
| hia_collection_prepare.py | a4c071e91e2294d3d4370aa16e57d31785541cf961f9183d1bbf3a631430fa1c |

## Build and read back the private package

Use a Python 3.12 environment with setuptools 84.2.1 for the pinned wheel
build. The script sets the source timestamp to 1767225600 and uses a
private umask. A different packaging environment can change the wheel
bytes and will fail the check. Omit both transport options to run only
the manifest and image test.

```bash
set -eu
umask 077
"$PYTHON" -IB tests/check_hia_hosted_manifest_v2.py \
  --archive "$ARCHIVE" --current "$CURRENT" --compiler "$COMPILER" \
  --packer "$PACKER" --installer "$INSTALLER" --output "$PACKAGE_ROOT"
```

The native binder writes the 12 single-image records, helper bundle,
report bundle and Worker bundle. The Python driver handles authoring,
subprocesses, file custody and external comparisons. It invokes the HIA
program 15 times on complete inputs. Eighty controls change one field,
substitute the old protocol tag or change the recipe table. All must
exit 16 with empty output. The packer test also requires rejection of
one changed inventory digest.

The completed component run observed the following identities. Run the
driver to obtain a new report.json with all request digests and native
collection receipts. The table summarizes the earlier observation and
does not replace its raw report.

| Product | Bytes | SHA-256 |
| --- | ---: | --- |
| Generated HIA source | 120136 | 6191120f95706f3c8555a6850f251471673a071421ff0c90d2a94dab61e9039a |
| HIAHMT02 table | 13690 | 25fe807f90da61c98ab4a2b50ed291064283df0ac287ad54a49515c2e3c9af1f |
| HIAHMF02 binder ELF | 817163 | 57cf9b730580114af902d99499216cffaff5af3b94f470f59984bb570c6a6b42 |
| Hosted wheel, 537 members | 6393704 | ce8b385a539709ef967634f48a7cd83bf9d514be2d4f0862e73490c9bef11709 |
| HIASET01, 29 members | 9078567 | b6c7260c86c22902857d29f773ac5ac079c62cfa287cab19fa23426deb7cf916 |

The full component run took 41.85 seconds on the test machine. It passed
private install, verification, attestation, exact repacking, wheel
readback and the installation-manifest identity query. The component
driver sends zero business requests. The resulting receipt describes
a collection install. It grants no native Worker admission, runtime
selection, service activation or deployment.

## Separate business-session qualification

Use a Python environment with the project's JSON Schema dependencies and
verification dependencies. The driver uses the current repository's
scripted v2 optimization scenario, issuing each request through a fresh
local Worker CLI process. All processes share a new test state directory.
The script checks the request digest, profile, identity, schemas, rollback
and final slot snapshot. It does not exercise Rust MCP or SSH transport.

```bash
"$SESSION_PYTHON" -IB tests/check_hia_hosted_manifest_session.py \
  --current "$CURRENT" --package-root "$PACKAGE_ROOT" --output "$SESSION_OUT"
```

Keep private.jsonl, private-scene.json and the state directory private.
A completed session writes its own report.json. An interrupted test can
leave an intent with no confirmed result. Preserve that directory and
use a different new directory for any independent run. The original
session had no confirmed terminal report when the environment went
offline. No completed business-session claim follows from the package
check.
