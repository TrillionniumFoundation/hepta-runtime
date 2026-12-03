# Verify native terminals in the published-job lifecycle

The acceptance, fresh-Agent and loaded-byte readers already use the shared verifier from #322. The published-job lifecycle still consumed the raw deferred `_hia_terminal` envelope, so a witnessed completed job could remain unconfirmed until its original 30-second deadline. Its cleanup would then request cancellation unnecessarily.

This successor reads the original native control stdout through the same strict verifier before either terminal polling or cleanup classification. It records the independent verification beside the original command capture. Raw control stdout, original job/request identities, complete receipt/witness/stream checks, the 15-second control bound and the 30-second terminal bound are unchanged.

## Actual Desktop controls

The retained original 1,796-byte exit-4 envelope reproduces the prior unknown-terminal refusal using a controlled clock; no original business job is replayed. The exact original failure log and observation digest are retained.

The corrected complete acceptance suite passed 33/33 in 3.389 seconds, and the lifecycle suite passed 26/26 in 1.156 seconds. The five added controls exercise private on-disk witness readback, immediate single-read classification of original exit 4 as failed, separately witnessed success, missing/corrupt evidence refusal, nonterminal/cancel acknowledgement preservation, and the original deadline after verification. All 21 original lifecycle controls run unchanged.

These reader controls do not repair the actual native Worker launcher refusal or qualify the complete installation campaign. Exact source hashes, durable job outcomes and unabridged logs are in `report.json` and the adjacent capture files.
