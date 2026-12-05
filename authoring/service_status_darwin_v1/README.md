# Darwin service status through the native public worker

This profile extends the existing `service_status` route with an Apple arm64
helper. The observation parser, command construction, JSON output, service
ordering, per-probe budget and aggregate budget are HIA programs. `owner.c`
provides the explicit C/libSystem adapter for storage, file descriptors,
`posix_spawnp`, clocks, `kqueue`, signals and child reaping. The Apple emitter
uses the original verifier and an explicitly separate borrowed-bytes ABI.
It does not widen the existing Linux compiler target gate.

This is an executable HIA application path with a mechanical C owner and an
explicit Apple construction profile. It is not a fully HIA-selfhosted Darwin
compiler or a claim that every runtime tool has been replaced.

## Product boundary

The existing global service wire image at slot 123 now also accepts a distinct
64-byte `HSSBQ001` bootstrap request. The service owner saves its validated
platform kind in its private context and calls that image. The shared bootstrap
image at slot 79, all global slot assignments and the existing service reply
wire remain unchanged. The complete original assembly prefix can be recovered
by reversing the two service-specific changes.

Linux bootstrap command bytes remain identical. The Darwin command uses the
platform's ordinary `dd` full-block reader with shell append redirection, while
retaining the original framing, byte limits, temporary-directory ownership and
failure behavior. The helper retains the original 3-second probe, 15-second
aggregate and 20-second outer SSH deadlines. Output-pipe EOF destroys the
owned pending child through the mechanical owner; a cancellation notification
alone preserves the original handler future.

Without `--darwin-helper-archive`, the normal build still constructs the
original 332 runtime images. The explicit Apple profile contains 335: the
original 332 plus three source-bound Apple HIA objects. Its Linux build freshly
compiles 158 direct members, 64 embedded service members and eight Linux helper
members. It admits the three Apple objects from their complete physical
construction archive and reports zero fresh Apple compiles in that Linux build.

## Retained physical input

`retained/SERVICE_DARWIN_RETAINED_V1.zip` is the complete qualified Apple
construction input, not a receipt-only substitute. Its size is 951,314 bytes
and SHA-256 is
`bab2b7410b41d6420ee48e7ac77d2d86cbfca77b64284d0ff5a133f830bc16e8`.
It contains 259 original files and `ARCHIVE_MANIFEST.json`, including HIA
sources, emitted LLVM, physical objects, the actual executable, compiler and
linker records, native observations, original failures and successful component
qualification. Original physical modes are recorded in that manifest; ZIP
container default modes are not executable-mode authority.

`scripts/public_service_darwin_build.py` checks the entire archive, current HIA
and owner sources, all three complete re-emitted IR programs, symbol alias
inverses, physical objects, Mach-O layout, imports, actual executable and the
original nine-case Apple qualification. The only imported runtime library is
libSystem. The helper is 69,912 bytes with SHA-256
`496797265d89741c20845c94058a27724bc313b24b677fa8dd503b3e3a2ddbbb`.

## Fresh normal construction

Run from Linux x86-64 with the project's original CPython 3.14 environment.
Use the exact D3 source checkout and bootstrap required by the normal builder,
and the complete 6056 service source/cold input required by its existing
admission. The Apple profile does not replace or relax either dependency.
Use new output directories and a private existing temporary directory.

In the commands below, `R` is the runtime checkout, `D` is this directory,
`WORK` is a private work directory, and the remaining uppercase names are
explicit paths to the admitted dependencies. No historical machine path is
required by these entrypoints.

```sh
D="$R/authoring/service_status_darwin_v1"
python3 -I -S -B "$D/qualify_normal.py" \
  --runtime "$R" --expected-head "$EXPECTED_HEAD" --expected-tree "$EXPECTED_TREE" \
  --hepta "$D3_SOURCE" --bootstrap "$D3_BOOTSTRAP" \
  --service-hepta "$SERVICE_SOURCE" --service-cold "$SERVICE_COLD" \
  --darwin-helper-archive "$D/retained/SERVICE_DARWIN_RETAINED_V1.zip" \
  --tmpdir "$PRIVATE_TMP" --output "$WORK/build" --invocation "$WORK/normal"
```

The wrapper invokes the unchanged normal public build entry with the original
900-second outer limit. It checks head, tree, tracked cleanliness, the complete
source binding and dependency pins before and after construction. A source or
dependency change causes a nonzero result. `--allow-unpublished` is only for an
explicit private development tree and records that scope; it cannot qualify a
published commit. `BUILD.json` and the actual ELF are checked independently.

## Original Rust reference and Linux regression

Build the source-pinned original Rust service oracle with its existing builder.
It preserves the complete original SSH owner and compiles the original service
entry, remote Python helper and SDK result conversion. Its host table is an
explicit fixture; it does not qualify configuration installation, MCP
concurrency or MCP cancellation by itself.

```sh
python3 -I -S -B "$R/tests/hia_native/public_service_success_original_v1/build_oracle.py" \
  --runtime "$R" --cargo "$CARGO" --output "$WORK/oracle"
python3 -I -S -B "$D/qualify_linux_regression.py" \
  --runtime "$R" --build "$WORK/build" --invocation "$WORK/normal" \
  --oracle "$WORK/oracle" --output "$WORK/linux15"
```

Cargo dependencies must already be available to the oracle's original offline
build, with their locked checksums intact. Dependency acquisition is separate
from qualification.

The Linux wrapper derives the original 15-case observer by unique, recorded
replacements and verifies an exact whole-source inverse. Only current-source
identity and the explicit two-platform bundle admission change. All 15 cases,
expected results, limits, cancellation checks and owned-child observations
remain the original ones. The complete original result is retained under
`linux15/cases/RESULT.json`; `DERIVATION.json` records the exact transformation.

## Apple construction and explicit SSH fixture

The existing component scripts can separately construct and qualify the Apple
helper on a real Apple arm64 host. Emit the three native HIA source files with
`emit_macho.py --hepta SOURCE --output INPUTS SOURCES...`; run
`build_macho.py --inputs INPUTS --output COMPONENTS`, then
`build_owner.py --components COMPONENTS --output OWNER_BUILD` on that host.
`qualify_owner.py --build OWNER_BUILD --original SERVICE_INSPECT_PY --output
OWNER_CONTROLS` executes the original nine component controls. Every source,
target, compiler, capacity and original time limit remains explicitly checked.
An independently rebuilt artifact does not inherit the retained archive's
qualification or identity merely because its source is similar.

For the public test, use an existing approved SSH alias to that Apple host.
Create a new disposable Ed25519 client key in the private Linux work directory.
Copy only its `.pub` file to the Apple fixture directory. The private key stays
on Linux. Copy this directory's source scripts to Apple with their exact bytes
and modes. Run the Apple fixture owner as the ordinary account, using a new
output directory and its actual helper construction:

```sh
/usr/bin/python3 -I -S -B "$MAC_SOURCE/mac_public_fixture_owner.py" \
  --build "$MAC_OWNER_BUILD" --client-public-key "$MAC_PUBLIC_KEY" \
  --output "$MAC_FIXTURE"
```

Keep that process running. It owns a new loopback-only unprivileged SSH daemon
and its new host key. Its private authorized key supplies a private PATH and a
process marker only for this fixture. It snapshots existing account SSH files
and never modifies them. It does not alter or start/stop real services.
Wait for `FIXTURE_READY`, and copy that complete `RESULT.json` to Linux as
`MAC_READY_REPORT`. Then run the Linux forwarding owner in another process:

```sh
python3 -I -S -B "$D/own_mac_forward.py" \
  --mac-target "$MAC_TARGET" --mac-fixture-report "$MAC_READY_REPORT" \
  --client-key "$CLIENT_KEY" --output "$WORK/forward"
```

It verifies the public-key identity and fixture report, opens one owned
loopback forwarding channel using the existing strict-known-host alias,
checks the fixture PATH, and writes `FIXTURE_FORWARD_READY`. Its private
client configuration is used only inside the original fixture's namespace.

## Actual public Apple route

With both fixture owners still running, execute the normal worker through
ordinary MCP stdin/stdout:

```sh
python3 -I -S -B "$D/qualify_public_darwin.py" \
  --runtime "$R" --build "$WORK/build" --invocation "$WORK/normal" \
  --oracle "$WORK/oracle" --forward "$WORK/forward" --output "$WORK/mac11" \
  --mac-target "$MAC_TARGET" --mac-root "$MAC_STATE_ROOT" \
  --mac-fixture-root "$MAC_FIXTURE"
```

The eleven controls include real loaded and missing services, duplicates and
ordering, exact ordinary and modern SDK result objects, explicit fixture
capture failures and Unicode truncation boundaries, 64 ordered results, the
original per-probe and aggregate budgets, concurrent requests, notification
retention and pending destruction after the original five-second EOF drain.
Modern behavior uses the original per-request protocol metadata helper;
an initialize request does not by itself establish that protocol version.

Local SSH kill and reap are parsed from actual syscall traces, including split
unfinished/resumed calls. Remote Apple observations bind process identity and
executable bytes; they are explicitly process observations, not a remote
syscall trace. The helper must remain alive during the original drain and its
current manager must disappear before the original three-second probe expires.
No pending request reply may appear after transport destruction.

Finally, create a `STOP` file in each **owned fixture output directory**, wait
for both owners to exit, and retain their terminal reports. Successful cleanup
requires no live owned processes, no forced cleanup error and unchanged
existing account SSH files. Keep private keys outside versioned artifacts.

## Scope of evidence

Every execution binds the current source, normal build, actual ELF, physical
helper bundle and original oracle before and after the run. Component, normal
construction and public-route results remain separate. Earlier successful
receipts are retained as historical evidence and do not qualify a later Git
head. Full service semantic completeness, whole-runtime replacement and full
Darwin selfhosting remain separate claims.
