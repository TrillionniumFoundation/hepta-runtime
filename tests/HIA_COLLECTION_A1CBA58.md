# Private Worker trial at Hepta a1cba58

Use [Hepta a1cba58](https://github.com/TrillionniumFoundation/Hepta/tree/a1cba585fe93d51a3e2c8131bbfc5f362cd1b52b)
on the builder, controller and Linux x86-64 Worker. Keep all three checkouts
clean. This is a private, ordinary Python and SQLite Worker with twelve
native helpers. The check exercises an installed wheel through an existing
authorized SSH route. It leaves production settings and service selection
untouched. The [older trial](HIA_COLLECTION.md) still uses d458514.

## Reproduce the inputs

The [Worker build instructions](https://github.com/TrillionniumFoundation/Hepta/blob/a1cba585fe93d51a3e2c8131bbfc5f362cd1b52b/experiments/hia_native_worker_build/CURRENT.md)
cover the source builder, operator bundle and the two HIASET01 transport
programs from Hepta 33c3a026. Only the transport programs come from the
historical build. The wheel, catalog and helper inputs use a1cba58.

The recorded Linux builder used Python 3.14.4 and setuptools 78.1.1.
Set `umask 077` and export `SOURCE_DATE_EPOCH=1767225600` before building.
Check the resulting wheel and collection against the following identities.
The wheel size alone cannot identify the build. A different workspace
using setuptools 84.2.1 produced the same size with a different generator,
WHEEL record and ZIP permissions.

| Artifact | Bytes | SHA-256 |
|---|---:|---|
| Wheel | 6,395,687 | `69c127beb4155d07b388e2a46d8d5731bd82555b2d62c86edcd3c04229888ad5` |
| HIASET01 | 9,080,550 | `85bf9508a12985db8f156507d16b27a7950079a6d20cbecfbcbc8e08ab174c77` |

The final command in the build instructions runs the original 42-request
local test as part of packaging. Our timed run separated those stages.
We checked the exact 29 files in the private depot against the package
inventory before and after calling
`experiments.hia_native_worker_build.worker_collection.replay` with a
fresh output directory, that depot, its wheel name and the checked file
bytes. The Python 3.14.4 host took 289.118 seconds for replay alone. The
original per-request deadline was 120 seconds. The candidate improved in
the scripted evaluation, stale adoption was refused and rollback restored
the baseline. The local test makes no network requests.

## Generate the reviewed test programs

Use a new absolute private `PROGRAMS` directory outside each checkout
on both controller and Worker. Run at the Runtime checkout root.
The generator checks five frozen inputs and outputs before writing.
Only the installation and preparation programs differ between versions.

```bash
set -eu
python3 -IB tests/test_hia_collection_a1cba58.py -v
python3 -IB tests/hia_collection_a1cba58.py --output "$PROGRAMS"
python3 -IB "$PROGRAMS/test_hia_collection_prepare.py" -v
python3 -IB "$PROGRAMS/test_hia_collection_install.py" -v
```

Transfer only the verified collection and two transport programs over an
already authorized channel. On Linux, use three absolute paths to these
single-link files and set `BASE` to an unused directory on a private
executable filesystem. Do not point it at a current installation.

```bash
python3 -IB "$PROGRAMS/hia_collection_install.py" \
  --package "$PACKAGE" --packer "$PACKER" --installer "$INSTALLER" \
  --output "$BASE"
```

The measured Python 3.12.3 installation took 23.690 seconds excluding
transfer. It checked 29 collection members and 535 wheel files, refused
a changed attestation, repacked identical bytes and read the installation
manifest. The native installer's publication flag concerns that directory
only.

## Prepare and run one private campaign

The controller needs a trusted Rust Runtime and an independently verified
digest, local clean `HEPTA` checkout, and an existing dedicated one-host
operator `TEMPLATE`. Set the template's Worker working directory to the
clean remote Hepta checkout. Check that its backend, catalog and Worker
digests match `IDENTITY` in the generated preparation program. The old
Worker digest is refused. Keep the existing route and permissions.
Use the remote absolute `BASE` from installation, a fresh remote `SESSION`,
a new local `TRIAL` and a unique private `CAMPAIGN` label.
The preparer creates a copy and checks it without sending any requests.

```bash
python3 -IB "$PROGRAMS/hia_collection_prepare.py" \
  --template "$TEMPLATE" --remote-collection-root "$BASE" \
  --remote-root "$SESSION" --output "$TRIAL"
```

Review the private configuration before running the next command.
Keep the generated observer, controller data, raw report and journal
private. If interrupted, preserve this campaign and reconcile its original
owners through the [lifecycle observer](hia_cross_host_lifecycle.py).

```bash
python3 -IB "$TRIAL/observe.py" --runtime "$RUNTIME" \
  --runtime-sha256 "$RUNTIME_SHA256" --hepta "$HEPTA" \
  --hepta-revision a1cba585fe93d51a3e2c8131bbfc5f362cd1b52b \
  --config "$TRIAL/qa.json" --output "$TRIAL/qualified" \
  --remote-root "$SESSION" --campaign "$CAMPAIGN" --mode default
```

The macOS controller used Runtime source
`48532f57f92e9ea1b30174df2f2efdd168a1ee92` and the original lifecycle
observer from `7c1ec65e09a8a77b6af1792561be7046f13dbbc1`. The generated
observer adds exact package, wheel and helper checks. Its digest depends
on the two private paths.

The recorded campaign passed all five checks in 555.895 seconds, including
controller restart, source checks and result verification. This excludes
transfer, packaging and installation. It covered all twelve Worker tools
in 42 requests and replayed all 42 after restart. Both sessions agreed
on the 42 original owners, results and logs. The scoped candidate improved,
the stale adoption returned `E_HIA_GENERATION_STALE` and rollback restored
generation 0 at epoch 2. These are measurements of this private workload.
They do not qualify a native installed release or a production deployment.
