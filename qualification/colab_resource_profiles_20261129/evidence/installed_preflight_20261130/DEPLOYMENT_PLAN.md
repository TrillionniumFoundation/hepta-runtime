# Retained-release deployment of the closed Colab resource profile

The actual installed inventory on 2026-11-30 verified two complete retained releases and every runner referenced by the three original account ledgers. Their 196 existing jobs remain attached to their original runner identities. The stable dispatcher source matches the reviewed dispatcher at commit `30ec7cd96657644d10e25d3169537df2b2299594`; changing the stable wrapper is unnecessary for the Colab release update.

The new release contains exactly the 14 Python files and 221,365 source bytes in `SOURCE_QUALIFICATION.json`. All files have been retrieved from that exact commit and independently matched by complete UTF-8 size and SHA-256. The canonical source envelope is 235,668 bytes (`76ffaa78a8b38e2fb98c792c88ba054d0a864e5bbc4184f1c6d3046f31a8e90d`); its complete gzip is 55,380 bytes (`712d2ead5c207cf66cdba7c54f8124bdbaee7fec7e28c8ce2e34b02e29a658c5`).

## Current state

The official create-only transfer of that gzip returned an original SSH deadline failure without a conclusive publication acknowledgement. The subsequent same-file readback could not reach any configured transport. The transfer remains UNKNOWN. The staging program has not been invoked, no release has been installed, and the release-map current pointer remains unchanged by this work. Only an authenticated readback of the same complete file can resolve this transfer; no scientific task is attached to it.

## Preparation before changing current

1. Recover the original complete transfer and verify its exact size and SHA. Do not split the file, change routing, copy authentication or overwrite an unrelated file.
2. Authenticate the existing release-map bytes against the actual inventory. Create a new release directory without overwriting any existing version. Decode the bounded source envelope, verify all 14 file pins again, write the complete directory, and fsync its files and parent directories.
3. Load the unchanged reviewed dispatcher and apply its `_release_map` and `_verify_release` checks to every retained release and to the new release. This includes every `.py` file, rejection of unmanifested executable code, trusted path ownership/modes and the resolved Python ELF hash.
4. Keep the configured SDK virtual-environment interpreter path for execution. Read its distribution metadata and the four official SDK source files listed in `SDK_SOURCE_CONTRACT.json`. Confirm the actual pinned Google commit/source identity, Python compatibility and `jupyter-kernel-client==0.9.0`. No OAuth, keyring, credential export or resource creation belongs to this phase.
5. Build a proposed map containing every original release entry unchanged, plus the new complete release. The only change for new requests is `current`. Save the exact original and proposed bytes privately. Recheck every account's original ledger in a bounded read-only transaction, including existing WAL semantics, and ensure every historical runner remains mapped.

## Atomic publication and readback

Use the official file API's version-pinned atomic byte write for the release-map. The expected version must come from a fresh read whose bytes still match the original map; an unrelated change aborts publication. The file API preserves and checks the current ownership, mode and supported metadata. Do not implement a fallback overwrite if that API rejects the action.

After publication, read back the actual stable wrapper, dispatcher, complete selected release and map. Check their exact hashes through the real path chain. Validate the dispatcher plans for real existing job identities from each represented original runner/account pair: each must still select `original_runner` and its original release. Validate a confirmed-absent key through the unchanged ledger to show that a new request selects the new current release. A plan is not a cloud computation, and it is not treated as allocation proof.

Only then run the formal `manage readiness` or `manage inventory` entry through the actual stable launcher. Readiness may initialize its management Journal locally; it is not claimed to be wholly side-effect-free. It must not allocate a runtime. Preserve all errors, returned blockers and exact release/profile identities.

## Recovery and rollback

An uncertain map-write acknowledgement is reconciled by reading that same map, without restarting a scientific request. If the new map is installed but its qualification fails, rollback changes only `current` to the previous verified default while retaining the new release entry, source directory and runner mapping. It never restores the old raw map by deleting the newly installed mapping. Version-pinned writes must reject intervening changes. Existing jobs remain readable under their original versions; no old payload, profile or runner hash is rewritten.

## Router and scientific scope

PR219 also changes the separate compute router's resource planning and receipt checks. Updating the Colab adapter alone does not qualify an installed router. Before new four-job research execution, authenticate that router's actual stable entry, versioned source/config and legacy-request behavior; retain its prior source and current state during any reversible update.

The closed research contract is `research-3600s-128m-v1`: at most 3,600 seconds, 128 MiB per artifact and 8 MiB output. Legacy requests remain `legacy-600s-32m-v1`, with absent and explicitly legacy selectors retaining the original semantic identity. This deployment does not extend any prior study budget or restart an old UNKNOWN request. Actual cloud availability, input staging, complete output retention, newly frozen scientific source and one-attempt study quotas remain separate gates.
