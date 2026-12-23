# Private Core and Runtime package installation

The v3 private release contains the exact selected Runtime binaries, all tracked
Core source, the original cold/compiler, language, MCP and six formal reports,
and the operator install/upgrade client with its complete Python import and
configuration inputs. The package has no Git checkout.

## Select and inspect an extracted package

Select the manifest SHA-256 from the release channel you have chosen, and extract
the archive into a new private directory while preserving its file modes. The
archive root is `hepta-core-runtime/`. Verify the complete archive SHA-256 from
the selected channel before extraction. A generic Python `tarfile` data filter
adds owner-write permission to readonly inputs; that changes the pinned B3 mode
and is correctly refused. Preserve the selected ordinary archive modes (for
example with GNU tar after the complete archive digest check); never repair
permissions on an unverified payload. Run the entry with isolated Python imports:

```sh
python3 -I -B /absolute/hepta-core-runtime/deploy/release_package.py \
  --manifest /absolute/hepta-core-runtime/manifest.json \
  --expected-manifest-sha256 SELECTED_MANIFEST_SHA256 \
  --check-client-import
```

Admission checks every ordinary package file and directory, all byte/mode pins,
both binaries, the exact retained source inventory, both catalogs and deployment
contracts, the fixed Core/Runtime pair, and retained build/proof member bindings.
It loads the Client from captured source bytes without connecting to an endpoint.
It does not execute a Worker, install a service, or authenticate a publisher.
The digest selects bytes; the operator obtains it from their chosen channel.
Original qualification reports retain their original scope.

Original reports remain under `qualification/`, Core source under `core/source/`,
and the admitted cold B3 under `core/cold-B3.bin`. The package's false flags for
service installation, cross-boot recovery, whole native Worker, full-language
formal proof, and Mac/Android release qualification remain unchanged.

## Explicit operator installation

Use the existing normal Linux login and explicitly selected existing SSH aliases.
Keep the report outside the package. The original installer still checks those
actual hosts, requires its original user-systemd environment, refuses an existing
installation, and preserves the original rollback behavior.

```sh
python3 -I -B /absolute/hepta-core-runtime/deploy/install-operator-user.py \
  --binary /absolute/hepta-core-runtime/bin/hepta-runtime \
  --release-manifest /absolute/hepta-core-runtime/manifest.json \
  --expected-release-manifest-sha256 SELECTED_MANIFEST_SHA256 \
  --host main=EXISTING_SSH_ALIAS --out /absolute/reports/install.json
```

Use the original `--check-only` to inspect declared hosts first. That inspection
performs original SSH probes; standalone package admission performs no host probes.
Supplying only one package-selection argument is an error. A changed package is
refused before service activation. Omit both selection arguments only for the
original clean Git-checkout path; failed package admission never falls back to Git
or an unbound binary.

## Explicit upgrade

The same package-selection arguments are available on
`deploy/upgrade-operator-user.py`. Its original successful real-host matrix,
installed host set, matching source revision and binary, original active process,
DC rescue service, once-only job recovery, rollback checks, and unchanged
configuration/token requirements still apply. Source-only or mocked service tests
are not such a matrix. The receipt labels package source identity as the
caller-selected declaration with its exact retained inventory; it manufactures
no Git HEAD.

A successful admission or `--help` smoke only checks archive/client compatibility.
Actual installation and upgrade remain separate operations with their own
original reports and authority.

## Release workflow client smoke

After the original build, cold, language, MCP and six formal gates, the release
workflow checks the sealed archive receipt against the same source pair, validates
every member, and creates a new private extraction using descriptor-bound writes.
Only newly created files receive the selected ordinary modes. It then actually
runs standalone admission with Client import and both operator entry points with
`--help`, without Git metadata. The retained smoke report and original Python
streams bind the original archive and manifest digests; Runtime execution and
service installation remain false for this check.

The first installer refuses every pre-existing unit/config/token name, including
a dangling symlink. Its initial files are published atomically with create-only
semantics; a name introduced after the initial check also causes refusal.

## Standalone manifest-v2 compatibility

The independent `scripts/build_private_release.py` builder retains its closed Linux manifest-v2 format. The same operator entry points accept this format only by its explicit manifest SHA and exact schema. The standalone manifest declares source/build metadata and verifies complete payload bytes; it does not contain or inherit the v3 formal, cold, language or MCP qualification. A v3 admission failure never selects the standalone consumer as a fallback. Newly built standalone packages include the versioned consumer and the original install/upgrade Python import closure, and can be consumed without a Git checkout.
