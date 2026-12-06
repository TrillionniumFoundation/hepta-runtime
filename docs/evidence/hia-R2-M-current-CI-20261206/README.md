# R2 CI observations and explicit M Worker development differential

This evidence preserves the original R2/F admission failure and the later explicit M-input development checks. It does not mark the original workflow green, change the R2 selector, or qualify an installation or a release.

## Frozen identities

- Runtime: public commit `2dedcaa13daf9ffbbbbe385dc8bc6e6506d80623`, tree `9176f169b29d06af649cbccc09cc06e27665330f`.
- The actual R2 selector still selects Hepta F. The original F Worker was not replaced in its original job.
- The later development differential explicitly uses the M Worker built from private M `309c203b3c6e1461db5c50e167f905ba501e7beb`, tree `8ef053ad30f62225511db0efde231894291e0402`. Public M `4cd427498b4b1abe03b43bbcf71b0539b80c87ac` has that same tree. This is an explicit input change, not the original R2-selected F tuple.
- Actual Worker image: 373621 bytes, SHA256 `5c57643c8ba3a5e2a2c4a7e935e286706df85fc65e509e13f8048a90f61411f2`. The original seven-root / sixteen-native-call component construction receipt and its actual image are included.
- Complete Runtime physical inventory: 30558 files / 1213937441 bytes. The 11977811-byte inventory has SHA256 `b3eb941157f756246ac8f9d526c7f685f5ce2a453acdda5ad860f04f406e9be6`; both final checks retained exact content, modes and observed identity metadata, with clean tracked status.

## Separate actual observations

| Scope | Actual result |
|---|---|
| Original 9000-second R2 CI job `1a24811aa4f-e37d-11a43` | First five fmt/check/clippy commands passed. All-features ignored native admission failed with command exit 100: the F Worker refused the admission identity frame. The later commands were not executed in that job. The failure and all original records remain included. |
| Original additional Python blocks | Six blocks / 33 actual commands passed. These are retained as their original separate observations. |
| Explicit M all-features differential `1a249a4a924-e37d-12b98` | The original ignored selector executed one test and passed; 2773 other tests were filtered. The test took 23.401 seconds; the complete development owner took 63.623670 seconds. |
| New independent remaining-command job `1a249a871d8-e37d-12bdd` | Six original commands passed under a new, explicitly declared 9000-second work budget. Complete owner time: 3928.818209 seconds. Authoritative durable exit 0, no timeout/cancellation, complete untruncated output. |

The remaining-command job ran the complete original no-default nextest invocation: **2684 passed, 36 original default-unexecuted tests**. Its original ignored native-admission selector then passed **1/1**, with 2719 other tests filtered. It next executed the unchanged original release `--bins --examples` build, JavaScript cancellation smoke, REA parser/Linux-denial smoke, and Python ZIP-to-Rust static check; all four returned zero.

The original no-default test flags retained one test thread, zero retries and no-fail-fast. Both ignored selectors retained `--run-ignored all --ignore-default-filter --no-tests fail`; no zero-test selection was accepted. All six command owners observed completed leader waits, ECHILD and absent original process groups. Final cleanup reported no remaining children. The Runtime source and selected M image retained their original before/after identities.

The full all-features nextest suite was not executed by this remaining-command owner. The reports explicitly retain `single_original_workflow_executed: false`, `full_ci_executed: false`, `release_qualified: false`, `installation_qualified: false`, and `original_CI_window_reopened: false`. Separate observations are not combined into a fictitious single CI run, nor do these observations erase any separate release-suite failures.

## Complete records

The archive contains 104 regular-file members and 16547690 payload bytes. It includes the original F failure's complete nested evidence archive, all raw child stdout/stderr and owner/request records for the two explicit M development scopes, the six Python blocks, literal CI scripts, the actual M component and receipt, and the complete Runtime inventory. Every member was independently read back against the exact manifest. Source and target build caches were not changed by archival.

The archive is 3961036 bytes, SHA256 `bc7a58b9f546ebe3c507c02a7a56a5f5cc3d48c7291ae240facbbcdbdb960682`. It is published as eight consecutive parts. [The archive report](complete-evidence-report.json) records each original part size and SHA256; [the full manifest](complete-evidence-manifest.json) records all members. [The remaining-command report](remaining-report.json) and [authoritative terminal](remaining-durable-exit.json) are directly readable.

Reconstruct from a checkout with the exact original part checks:

```python
import hashlib
import json
from pathlib import Path

root = Path("docs/evidence/hia-R2-M-current-CI-20261206")
report = json.loads((root / "complete-evidence-report.json").read_bytes())
parts = []
for item in report["parts"]:
    raw = (root / Path(item["path"]).name).read_bytes()
    assert len(raw) == item["bytes"]
    assert hashlib.sha256(raw).hexdigest() == item["sha256"]
    parts.append(raw)
raw = b"".join(parts)
assert len(raw) == report["archive"]["bytes"]
assert hashlib.sha256(raw).hexdigest() == report["archive"]["sha256"]
(root / "complete-evidence.tar.xz").write_bytes(raw)
```

The archive took 6.213454 seconds to create and verify, after the qualification endpoint. Publication and external readback have their own scope; they do not extend either original work window or turn unrecorded operator costs into zero.
