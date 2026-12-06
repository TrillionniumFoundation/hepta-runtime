# Public HIA observation: direct compatibility routes

The explicit native observation build now connects `process_read` and
`process_status` to the system-jobctl and bound-Python compatibility routes.
The same public executable retains the installed-native routes. Qualification
executes the public JSON-RPC entry, real SSH, the original Rust observation and
completion owners, and persistent completion audit files.

This increment extends the graph published at
`b39e8324216b1890c6295625cb597a526291e800`. It does not select this experimental
graph as the default product. Pool routes, removal of the preceding runtime,
and whole-runtime qualification remain open.

## Product and route ownership

The ordinary baseline has 332 HIA images and 164 physical images. The new
construction replays its complete original pack argument block and reproduces
the original executable byte for byte before applying the reviewed frontend,
configuration and observation additions. The resulting graph has 220 physical
images and an 82-entry private table backed by 58 compiled components. Repeated
table entries borrow immutable admitted images; they do not represent additional
compilations.

The qualified executable is 74,375,168 bytes, with SHA256
`a087a20579604491a3030e5d54dbeaf77a5cd2bd08a1fd49d16c16ba61c57655`.
Public selectors 42 and 43 reach global slots 135 and 136. The request owner
retains the original route decision and these private execution slots:

| Slot | Route | Qualification in this increment |
| --- | --- | --- |
| 0 | Installed-native read | Four real SSH cases retained |
| 1 | Installed-native status | Running and terminal cases retained |
| 2 | Requested pool read | Open |
| 3 | Requested pool status | Open |
| 4 | System-jobctl read | Five real SSH cases |
| 5 | System-jobctl status | Ten real SSH and helper-selection cases |
| 6 | Bound-Python read | Five real SSH cases |
| 7 | Bound-Python status | Ten real SSH and helper-selection cases |

The factory grants the new owners the same actual read hub, installed controller
cell, initial environment, status-helper capability and process-wide statx
anchor. Each status request owns its operation instance. Request owners are
released before their borrowed operation; all requests and helper loans finish
before the process-level environment-helper capability is released. Four
environment caches retain separate successful or failed admission results.
Installed helpers keep their existing caches, and raw terminal-receipt clones
remain separately owned. An environment memfd may validly be descriptor zero.

The original generated environment-helper assembly uses AT&T syntax. The linker
surrounds that complete, unchanged source with explicit syntax directives; the
other assembly remains Intel syntax. Its complete source relationship and all
factory changes are independently reversible.

## Original behavior retained

System reads preserve the original fixed jobctl command, JSON followed by a
newline, and one absolute 20-second SSH deadline. The caller uses its original
16,384-byte default without adding a new caller-side clamp. The installed
endpoint retains its own rules. Bound-Python reads retain the original private
remote code, JSON without an appended newline, a 15-second deadline, and the
original limit clamp. Error formatting follows the corresponding original
Rust branch, including full system stderr and the Python remote-JSON decoder.

Status executes the complete original loop. The public call fixes `wait` at
zero while still performing the original scheduling and optional helper work.
Python status uses the original 10-second SSH deadline. System status preserves
the early system branch, its 20-second deadline, and optional poll selection;
it does not acquire terminal helpers merely because unrelated environment
selectors are present. Helper execution retains its original five-second
limit. Private component tests cover nonzero wait and repeated polling without
changing the public entry contract.

An observation error returns through the original error path without starting
a completion audit. Success passes through the original completion owner and
pretty JSON rendering. Audit success requires the real append and required
barriers to finish. Cancellation retains an already submitted audit worker.
The public tests compare the complete returned text and completion event with
the original owners, including byte offsets, Unicode, error strings, and the
existing audit fields.

Audit evidence is captured from the actual file, not only a saved copy. Tests
that keep a session alive verify each preceding byte prefix before the next
legitimate append, then freeze the final file on close. Status cases bind the
observed file immediately. Error cases preserve either the exact preceding
bytes or `lexists == false`; close and terminal checks reject a late audit.

## Actual qualification

All public rows below execute the same executable digest. Counts describe
different domains and must not be combined into a claim of complete coverage.

| Gate | Actual result | Retained report |
| --- | --- | --- |
| Original entry and refusal controls | 17 passed | `observation-public-legacy-status-entry-v2/RESULT.json` |
| Installed-native observation | Read 4, status 2 passed | `observation-public-legacy-status-native-installed-v2/RESULT.json` |
| Bound-Python and system reads | Five cases per route passed | `observation-public-system-and-python-read-v2/RESULT.json` |
| Bound-Python status | 10 passed | `observation-public-python-status-v3/RESULT.json` |
| System status | 10 passed | `observation-public-system-status-v2/RESULT.json` |

Read cases cover default output, pagination, zero limit, a large caller limit
and a real refusal. Status cases distinguish installed helpers, unkeyed and
invalid-key jobs, environment-selected helpers, no helpers, admission failure,
missing witness or missing job, and selectors the original branch must not
acquire. The real system fixture is a completed systemd DynamicUser job with
actual logs, exit record and witness.

The imported read component retains its separate 146 original Rust comparisons,
146 assembled-carrier comparisons, 84 raw controls, 22 lifecycle controls,
seven clock controls and 21 original direct-leaf cases. The status component
retains 719 complete Rust comparisons in 73 processes, 9,949 HIA child calls,
1,151 real helper executions and 48 additional controls. Its environment
capability also has a separate 64-process, 640-row, 900-call qualification,
including four actual descriptor-zero processes. These are component results,
not additional executions of the public graph.

The source increment before this document and its receipt contains 84 paths:
41 occur directly in the current ROG public construction or qualification input
sets; 65 belong to the two independently qualified component exports, with
overlap. Their union is 80 paths. Two component documents, a source-layout JSON
and a source-copy helper are separately identified as data/documentation. The
new document and receipt likewise do not claim behavioral execution. The
receipt lists every path and each applicable source domain.

Twenty-seven complete retained reports, totaling 85,322,688 bytes, were read
back with fixed versions and full SHA256 checks. This includes prior failures
and superseded successes; readback does not rerun or upgrade those results.
The final archive has SHA256
`e509d71d77a77e892644fb2431aa4c1c441e8baee5a7101dcf704f42749862ec`.

## System fixture and reproduction

`prepare_public_system_jobctl_fixture.py` creates a fresh, task-owned real job.
It runs inside a private mount namespace so the original endpoint can read the
fixture policy without installing a shared policy. The public server and SSH
transport retain the ordinary user. The endpoint itself is unchanged:
`/usr/local/libexec/hepta-runtime-jobctl`, 3,674,042 bytes, SHA256
`980f14a6322b0632710c68241657bc3cb1c4087541a9f745974b002c760c34c1`.
The support reader checks the six exact fixture files using full bytes and
metadata before and after the public gates. It never changes those files.

The fixed 6056 source was also normally compiled and packed for an independent
endpoint comparison. Its output differs from the existing installed jobctl.
That comparison is retained explicitly: this increment qualifies calls to the
existing endpoint and does not attribute its bytes to the new compilation.
Likewise, a local Python executable pin is not an attestation of the remote
shell's resolution of literal `python3`.

Use the original normal baseline and admitted compiler/cold inputs with
`build_observation_process_images.py` and `build_observation_public.py`.
The latter retains its complete original baseline replay before adding this
graph. Exact build arguments and all input identities are in the construction
report and the qualification receipt. New outputs must be distinct directories.
The component documents provide the original Rust construction entrypoints.

After setting `R`, `BUILD`, `H`, `CONFIG`, `MANIFEST`, `ORIGINAL_READ`,
`ORIGINAL_STATUS`, `OUT` and a unique `JOB` to the intended private inputs,
the public compatibility consumers are:

```bash
T="$R/tests/hia_native/public_process_observation"
sudo -n /usr/bin/unshare --mount --propagation private \
  /usr/bin/python3.14 -I -B "$T/prepare_public_system_jobctl_fixture.py" \
  --output "$OUT/system-fixture" --job-id "$JOB"

/usr/bin/python3.14 -I -B "$T/qualify_observation_public_legacy_read.py" \
  --runtime "$R" --build "$BUILD" --hepta "$H" \
  --installed-config "$CONFIG" --controller-manifest "$MANIFEST" \
  --original-read "$ORIGINAL_READ" --routes both \
  --system-fixture "$OUT/system-fixture" --output "$OUT/read"

/usr/bin/python3.14 -I -B "$T/qualify_observation_public_legacy_status.py" \
  --runtime "$R" --build "$BUILD" --hepta "$H" \
  --installed-config "$CONFIG" --controller-manifest "$MANIFEST" \
  --original-status "$ORIGINAL_STATUS" --output "$OUT/python-status"

/usr/bin/python3.14 -I -B "$T/qualify_observation_public_system_status.py" \
  --runtime "$R" --build "$BUILD" --hepta "$H" \
  --installed-config "$CONFIG" --controller-manifest "$MANIFEST" \
  --original-status "$ORIGINAL_STATUS" \
  --system-fixture "$OUT/system-fixture" --output "$OUT/system-status"
```

`JOB` must match the fixture creator's `hia-2c241863-` private-job prefix and
must not already exist. This is an explicit privileged fixture setup followed
by ordinary-user public execution, not a production installation command.

## Remaining work

Requested pool routes still require the real Profile capability, owner/worker
verification, agent lifecycle, query serialization, dispatcher, queue and SSH
master integration. A requested pool must never fall back to a direct route.
The derived exec-search workflow retains its separate real CI result; the
actor job was still queued at the last recorded check. This publication does
not declare that gate passed, qualify every one of the 136 tools, switch the
default product, qualify the independent installed Worker campaign, or remove
the preceding runtime.
