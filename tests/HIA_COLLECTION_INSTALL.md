# Reproduce the private wheel installation

The [lifecycle](HIA_COLLECTION.md) begins with an installed test package.
The [installer](hia_collection_install.py) creates that directory on a Linux
x86-64 development host. Use the 29-member d458514 package and the two
authenticated collection programs built from the 33c3a026 HIA sources.
Keep the package and executables in ordinary single-link files. The
installer requires the exact SHA-256 values checked in the trial.

The wheel was produced using Python 3.14.4, setuptools 78.1.1 and
`SOURCE_DATE_EPOCH=1767225600`. Two independent rebuilds reproduced all
6,388,050 bytes. One persistent-filesystem test timed out after packaging
while exercising the installed entry. The same test in a private temporary
directory passed the original deadline.

Set `BASE` to a new absolute private directory on an executable filesystem.
Supply absolute paths to the input files. If the original collection
observer retained its private transport programs as `pack` and `install`,
those files have the same digests as `hia-directory-release-set` and
`hia-release-set` respectively.

```bash
set -eu
python3 -IB tests/test_hia_collection_install.py -v
python3 -IB tests/hia_collection_install.py \
  --package "$PACKAGE" --packer "$PACKER" --installer "$INSTALLER" --output "$BASE"
```

The installer reads and checks all three inputs before creating any output.
It calls the native installer and verifier, supplies the 29-member source
inventory for attestation, checks rejection of one changed digest and
compares the repacked bytes. It extracts the authenticated wheel, reads
the ordinary Worker's installation manifest and rechecks all 535 files.
It submits no business requests and makes no service selection. The
installation receipt's `published` flag applies to that private directory
only. An existing output directory always causes refusal.
