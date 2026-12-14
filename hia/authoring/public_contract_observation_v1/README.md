# Versioned observation of the Runtime tool contract

This is a bounded observation, not a new production declaration or a closure report.

The Runtime candidate at `d9f443d67f24b74e30ed2d16e43dfd6e0893cd81` declares 136 names in the union of `source_registration.registered_tools` and `unregistered_tools`. The current session exposes 114 H-connector names. Their intersection is 113 and their union is 137. The candidate has 39 source-registered routes; 36 are exposed in this session. This adds zero production qualification or registration claims.

The one exposed name missing from the candidate declaration is `process_retire_unobserved`. Twenty-three candidate declarations are not exposed; all remain in the union. Three are source-registered: `rea_static_profiles`, `weight_bellman_plan` and `weight_profiles`. Configuration or feature selection may explain exposure differences; missing exposure is not evidence that a contract may be deleted.

The older `migration.json` handler list contains only 125 names. It omits 11 names present in the 136-name registration declaration. The machine-readable observation therefore derives the declaration set from both registration lists and records the omitted handler names.

`observed-contract-20261214.json` contains all 137 names and each membership flag. The union has 98 names without candidate source registration. That number is a registration gap, not a count of correctness blockers or a statement about whole-runtime completion. The exposure source is current connector metadata, not a fresh direct `tools/list` loopback response.

## Selected deployment evidence

The selected Mac release was freshly resolved and rechecked as `09464736e815-macos-arm64-launch-retirement-f581-v3`. The manifest SHA256 is `bf6cfcc683f242345a09d3db0637fa064a4c7786e449ba582457273b04170a2c`; the binary SHA256 is `ab55d57ae179ef06badb39e1c4e0f51474b54311e8805787e8823ed5c05d0741`. This proves selected files on disk, not the identity of code already loaded in a live service.

The exact 15970-byte included `launch_retirement.py` source was recovered from that pinned binary and matched the selected manifest's SHA256 `eaabdc3065ec4650625ff375bbcf9683d16357a42a40f257109d60f3bfe031ef`. `selected-helper-recovery.json` retains the readback identity and bounded recovery result. The helper was not executed; deployment configuration and credentials were not read, and the running service was not modified.

The helper is a real remaining Python dependency. Its original START identity, directory and lock ownership, immutable fence publication, sync/revalidation behavior and historical-unknown results must be preserved by a native replacement. `retirement-observed-input.json` records the currently visible input fields and semantic requirements, while explicitly leaving full public schema, controller source recovery, OS durability and route qualification open.

These files are an observation baseline for later contract reconciliation. They do not replace the candidate source manifest, activate a runtime, authorize old-stack removal or settle the 23 unexposed declarations. A final integrated source tree must regenerate its own manifests and complete its independent acceptance gates.
