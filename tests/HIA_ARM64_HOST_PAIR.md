# Two-host ARM64 object check

Run the Rust MCP controller on one machine and its existing Linux x86-64
Worker on another. The Worker runs six HIA components for JSON decoding,
canonicalization, Core admission, packet creation, lowering and container
writing. The targets are Android `aarch64-linux-android` ELF64 and macOS
`arm64-apple-macos13` Mach-O. Neither target needs to be reachable.

This test checks object contents and the lifecycle of each original
Worker over SSH. The six host components run inside an ordinary source
Worker. The native release selector and production configuration stay
untouched. The profile admits Core and emits canonical objects. It
does not evaluate, adopt or roll back code, prove the backend, link a
program, run the target or establish phone connectivity.

## Inputs

Use a clean Hepta checkout at
`a1cba585fe93d51a3e2c8131bbfc5f362cd1b52b` on both machines. Run the
commands from the Runtime checkout containing this document. The
executable used for this observation was built from
`48532f57f92e9ea1b30174df2f2efdd168a1ee92`. Supply the independently
measured digest of your executable. The observer checks the digest and
does not attest to its build. Use Python with jsonschema and isolated
mode. Keep all inputs and outputs under canonical absolute paths in
private directories. All output paths must be new.

Use the previously authorized SSH route and an existing private
single-host template for the same source Worker and catalog. The host
must already be a Linux operator with systemd ownership and detached
fallback disabled. The observer checks the existing permissions. Do
not change host settings for this test. The observed template used
a 120-second Worker timeout and a 1 GiB memory ceiling. A host in
operator mode does not provide a command sandbox.

## Prepare the six host components

Start with the successful [local object check](../docs/ARM64_LOCAL_OBJECTS.md).
Set `LOCAL` to that check's output root and keep the original owner
preparation in place. Pack only the six reviewed manifests and six
matching executable images.

```bash
set -eu
umask 077
python3 -IB tests/test_hia_arm64_pair_inputs.py -v
python3 -IB tests/hia_arm64_pair_inputs.py pack \
  --source "$LOCAL" --output "$ARCHIVE"
```

Transfer the package over the authorized route. Keep its SHA-256 as
`ARCHIVE_SHA` independently of the transfer. The observed package
had 144,196 bytes and digest
`76230d56f96eebf9772e6473732a7f209794088d829e6ec732df523dfaa39568`.
On the Worker use a fresh staging directory outside the checkout.
The install action only stages test files and queries the two private
installation manifests. Use a clean environment without prior HIA
profile settings.

```bash
python3 -IB tests/hia_arm64_pair_inputs.py install \
  --source "$HEPTA" --package "$ARCHIVE" --expected "$ARCHIVE_SHA" \
  --output "$STAGING"
```

Keep the reported `binding` as `BINDING`. Copy `$STAGING/private.json`
back to the controller as `CALIBRATION`. The backend identity depends on
the absolute installation location and the target profile. Always use
the measurements from this installation. Keep these files, the template,
configuration, journal and original reports private.

## Run a campaign

Use `android` or `macos` for `TARGET`. For each target run three groups
with distinct campaign names, controller directories and remote state.
Group `six` covers the six-argument function. Groups `small` and `large`
cover the other ten functions in two batches of five. Each group starts
with a fresh controller and includes a second controller for replay.
Use a fresh directory on the Worker as `SESSION`, separate from both
the installation and `REMOTE_SOURCE`. Set `LOCAL_SOURCE` and
`REMOTE_SOURCE` to their respective Hepta checkout paths.

```bash
python3 -IB tests/hia_arm64_pair_inputs.py prepare \
  --template "$TEMPLATE" --calibration "$CALIBRATION" --expected "$BINDING" \
  --source "$REMOTE_SOURCE" --remote "$SESSION" --target "$TARGET" \
  --output "$TRIAL"
python3 -IB tests/hia_arm64_host_pair.py \
  --runtime "$RUNTIME" --runtime-sha256 "$RUNTIME_SHA" \
  --hepta "$LOCAL_SOURCE" --hepta-revision a1cba585fe93d51a3e2c8131bbfc5f362cd1b52b \
  --config "$TRIAL/qa.json" --output "$TRIAL/qualified" \
  --remote-root "$SESSION" --campaign "$LABEL" --mode arm64 --group "$GROUP"
```

The ARM driver checks the SHA-256 of the original two-host observer
before extending it in memory. It adds the exact Worker arguments,
source and group checks and an object scene. Original owner checks,
same-request observation, inventory checks, clean exit and restart
comparison are inherited. If a read disconnects, observe the original
owner. Never launch a duplicate to infer an unknown result. Only
use `--resume-after-scene` with unchanged arguments after a completed
scene, confirmed controller exit and a complete original inventory.
This driver refuses publication recovery for an unfinished ARM scene.

## Check the result

Require `PASSED` and all five checks in the private
`qualified/report.json`. Verify the installation pins against
`private.json` and the six image digests on every row. Compare the
canonical Core, object and instruction hashes with the local
supplied-object results. The measured interval from freeze to emission
includes uploading inputs before context creation. The context budget
remains 60,000 ms. The original [single-host SSH export](../docs/ARM64_SIX_OWNER_SUBJECT_EXPORT.md)
has separate lane and deadline requirements.

Each target has 11 objects and 868 workload cases. The cases are input
data, with no target execution here. The expected request counts are
21 for the six-argument group and 81 for each larger group. Require the
same count of distinct original Worker owners and successful restart
replays for each group. Include the original report digest, elapsed
time and any disconnected observations when publishing a summary.
Time spent in overlapping campaigns cannot be summed as elapsed wall
time.
