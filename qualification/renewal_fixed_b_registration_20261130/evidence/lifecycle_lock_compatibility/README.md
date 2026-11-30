# Isolated lifecycle lock compatibility

The final registered source exposed a stale independent lockfile in the older lifecycle worker. Both original jobs stopped at `cargo metadata --locked`; neither compiled nor ran tests. Their failures remain unchanged.

An independent read-only job downloaded the two completed artifact ZIPs, verified their full SHA256, CRC and all members, and found byte-identical Cargo-generated proposals. The accepted proposal preserves all354 pre-existing registry identities and package contents; only the root path package's dependency list changes. The4 new internal packages and27 new registry package blocks exactly match the registered root lockfile.

Only the isolated lifecycle lock is updated. Root Cargo manifests/lock, Runtime source, scientific methods, original driver bodies and the seven completed registration controls remain unchanged. The dedicated compatibility job runs the original locked-resolution, format, check, clippy, unit-boundary and worker-build gates in both feature modes. It does not inspect or execute an original checkpoint.

The recorded reader CPU/wall covers readback, not the earlier original metadata attempts. Original cargo attempts did not have process CPU measurements; their wall timestamps are preserved in the complete logs. Compatibility compilation and tests remain pending until their own recorded terminal results.
