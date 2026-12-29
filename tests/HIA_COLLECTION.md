# Private HIASET01 wheel lifecycle

This trial uses the ordinary configured Worker, Python 3, SQLite and twelve
native helpers. It checks an installed wheel over an existing SSH route.
It does not create an installed-release subject or change the selected service.

## Inputs

Use [Hepta d458514](https://github.com/TrillionniumFoundation/Hepta/tree/d458514b6da89bdd1bdbee4576d32af46f5fbaae)
for both clean checkouts. The controller also needs a trusted Rust executable
and its independently supplied SHA-256. The remote Linux x86-64 test host
needs the original 29-member collection and the wheel installed from it.
Set `BASE` to the private remote directory with these entries.

* `worker.hiapack` has SHA-256
  `a955dc817d5cdd09bff7b4091a9e30c380dd38b527f4847f1e40b8e2df761d33`.
* `depot/<collection-sha256>` contains the native installer's 29 files.
* `installed` contains the 535 exact wheel files. All files checked in the
  two directories are regular single-link files with mode 0400.

The [preparer](hia_collection_prepare.py) pins this specific package,
including the wheel and the helper inventory. Packaging timestamps and
source changes can produce other wheel identities. Review any new package
separately. Preserve the original [lifecycle observer](hia_cross_host_lifecycle.py)
from Runtime `7c1ec65e09a8a77b6af1792561be7046f13dbbc1`.

Use a dedicated private `TEMPLATE` with one already authorized Linux
operator host and the ordinary source profile for the d458514 Worker.
Its working directory must identify the clean remote source. Use absolute
paths and unused private directories for the local `TRIAL` and remote
`SESSION`. Keep both outside the checked-out projects. The preparer creates
the private configuration and observer locally. It launches no processes.
Do not publish the generated files or the raw trial output.

```bash
set -eu
python3 -IB tests/test_hia_collection_prepare.py -v
python3 -IB tests/hia_collection_prepare.py \
  --template "$TEMPLATE" --remote-collection-root "$BASE" \
  --remote-root "$SESSION" --output "$TRIAL"
```

## Run once

Choose a fresh campaign label. Review the private configuration first.
The next command starts real Worker requests through the existing Runtime.
Keep the original evidence if the controller exits early. The lifecycle
observer checks recovery against the same campaign and original owners.

```bash
python3 -IB "$TRIAL/observe.py" --runtime "$RUNTIME" \
  --runtime-sha256 "$RUNTIME_SHA256" --hepta "$HEPTA" \
  --hepta-revision d458514b6da89bdd1bdbee4576d32af46f5fbaae \
  --config "$TRIAL/qa.json" --output "$TRIAL/qualified" \
  --remote-root "$SESSION" --campaign "$CAMPAIGN" --mode default
```

The observer keeps the original source and host checks. Before and after
the run it also compares the installed files against the wheel and the
package inventory. Each owner reply must bind the native helper digest.
The generated observer contains private remote paths, so its digest depends
on the installation. Rendering with the measured paths reproduced
`fa8fc6019df7954805c7f2d2bcf830df4ff08880c72c0767ca897e3d59472016`
byte for byte. The trial reported 42 distinct requests spanning twelve tools,
42 original owners and the same results and logs on replay after controller
restart. The scoped candidate improved, stale adoption was rejected and
rollback restored generation 0 at epoch 2.
