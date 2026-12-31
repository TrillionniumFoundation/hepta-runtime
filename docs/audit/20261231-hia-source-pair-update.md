# HIA source pair update — 2026-12-31

The Runtime source-pair manifest now selects Hepta
`4959d90065628ef211531e7272e74d4f980d11b3`. The original source-pair checker
completed against an independent complete local checkout, including actual
default Worker discovery. The ten checker, catalog, contract and pair inputs
were checked byte for byte after retaining the concurrent Colab fix
`0ee15de1a14a4099605fee887ae1ea8540ec587a`.

## What changed

- Bind the exact Hepta source commit and its 2,198-member selfhost support
  document. The default Worker digest changes to `a3745b9c…`; backend and
  12-tool catalog digests remain unchanged.
- Correct the native Runtime README's denominator. The retained migration
  input has 136 names, whereas the inspected production source declares 138.
  The frozen input has 39 registered / 97 unregistered routes; the inspected
  production source has 39 / 99. These are source registration counts.
- Preserve the original M3 observation, later CI terminal evidence and the
  incomplete audited-native artifact analysis at their exact source revisions.

The selection, qualification policy, installed service, execution permissions
and production replacement flags are unchanged. In particular,
`production_activated` remains false. A newly published source pair does not
inherit an earlier pair's Rust build or MCP qualification.

## Evidence and remaining work

| Evidence | Result and exact scope |
| --- | --- |
| [Original source-pair checker](20261231-hia-source-pair-4959d900.json) | PASS: 6,341 tracked Hepta files, exact commit/tree/catalog/support identities, actual default Worker. Original source-inspector and Worker limits remain 45 seconds. |
| [Original 4959 M3 development chain](20261231-hia-m3-4959d900.json) | PASS: 14 stages, including three expected interrupted-publication HOLD controls. All 173 Worker owners meet their original 45-second execution / 3-second cleanup conditions. This is not a Runtime MCP or cross-platform result. |
| [Original CI terminal evidence](20261231-hia-ci-terminals-89d-6d-4959.json) | Runtime 89d generic and Hepta 6d Core source/native succeeded. The included 4959 snapshot records source success and native still in progress. Counts and skips retain their original scope. |
| [Original 89d audited-native cancellation](20261231-hia-audited-native-89d-cancellation.json) | NOT PASSED: 98 recorded named checks are true, but the report remains STARTED. The final `hia_context` intent has no response; 25 later named checks, final source comparison and global cleanup remain unproved. Cancellation cause is undetermined. |
| [Runtime registration scope](20261230-hia-native-coverage-scope.json) | The original coverage command returns 0; `--require-source-complete` returns the expected 2. Source-complete and production-replacement flags remain false. |

The new exact Runtime commit containing this manifest still needs its original
build, native and MCP gates. Preserve the original 4959 M3 inputs for the new
MCP phase; an archive or a same-byte copy does not restore their original
physical custody. Current remote-control disconnection leaves one attempted
remote source-pair check unconfirmed. It was not replayed or labelled successful;
the independent local check has its own retained original outputs.

The full 4959 M3 archive was independently checked in its original remote
location. Its secondary Mac copy is unconfirmed. Small original API records
and the public reconciliation were separately retained. Qualification
durations in these records are observations, not controlled performance claims.
