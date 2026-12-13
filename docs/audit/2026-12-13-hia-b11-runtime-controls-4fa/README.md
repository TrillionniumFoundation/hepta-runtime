# Exact Runtime B11 targeted controls

Runtime `4fa469049b256c6e7be12107d37565fb1c340ab3` passed the original `cargo test --locked --all-features hia_ -- --nocapture` and `--no-default-features` commands: 59 passed, zero failed and zero ignored in each mode. Both complete original logs and the development-binary build log are retained. These filtered tests do not replace full CI.

The tracked source manifests were identical before and after the original Cargo job. The report identifies the exact compiled binary and its SHA256. Full before/after source manifest files remain in the task's evidence directory; this public snapshot includes their hashes and source identities, not those full manifest files.

The historical-checker Git fetch preflight retained its real 120-second timeout as HOLD. A separate operation retrieved the exact original Git blob through GitHub and checked its SHA1/SHA256, then passed the original three catalog controls for both the historical and current sources. This is not a relabeling or rerun of the timed-out operation, and the official workflows retain their original fetch and control sequence unchanged.

Actual local MCP lifecycle and all six official gates remain separate qualification records. This snapshot makes no claim about their terminal outcomes.
