# Pinned launcher and historical-fence compatibility canary

This plan is fixed before execution. The candidate under examination is the exact
main `START_CODE` from Runtime commit `0d6496483b0119bc8a55ee08779ac4e4d4ec0366`,
SHA256 `3a838133b624da622ff361f80831d03d6a67ecc4d62e7ea61135a4d3f1b02c4f`.
The independently retained old launcher remains
`b4a01e3fb1f7f24b174948d804dab7857e339900d36f29436e1023750166c2ec`.
Their identities will not be interchanged or inferred from a job timestamp.

Use the exact installed retirement Python owner, SHA256
`eaabdc3065ec4650625ff375bbcf9683d16357a42a40f257109d60f3bfe031ef`,
without changing its old-launcher pin, schema, scope, or historical-unknown claims.
The old controller input and 27-case test program are recovered from the retained
original job `1a2367e295f-50d7-3105` stdin archive and independently hash checked.
The current f581 owner files were recovered from job `1a236979256-50d7-3218` and
formatted with the original pinned formatter; all four match the installed
release manifest. No archived deployment/build script is executed.

Run the original 27 controls without edits as a recovered-source baseline.
Then run seven explicit main-launcher controls: complete fence; empty tombstone;
file-sync failure and same-fence reconciliation; launcher winning the real lock;
retirement winning the real lock; changed execution-root replay refusal; and a
deliberately damaged guard as a negative control for the detector. Only that
negative-control string omits the `launch.json` refusal. It is never a candidate,
never written into Runtime source, and must reach the refusing fixture backend
to show that the detector would catch an absent guard.

All processes run beneath a new private temporary fixture directory. The only
backend executable is a local `systemd-run` shim that records entry and exits
without dispatch. Detached fallback is disabled. The requested dummy executable
is `/usr/bin/false`; it must never be executed by a provider. Source inputs are
verified before and after the run. Logs, per-test outcomes, total wall time,
exact plan/source hashes, Python/platform identity and subprocess boundaries are
retained. Use macOS as the actual controller platform, with an explicit physical
task-local `TMPDIR` to avoid `/var` symlink spelling.

Passing proves only the selected future-launch refusal, lock interleavings and
retirement publication/observation behaviors for these exact helper bytes and
synthetic fixtures. It does not prove historical execution did not occur,
current-process quiescence, business-effect reversal, power-loss persistence,
or source provenance for any real legacy `launch_unknown` job. The existing
JobRecord lacks an original launcher digest. This gap remains open; neither a
passing canary nor replacing a pinned hash supplies that missing authorization.
The 37 unrecovered installed source files remain an explicit deployment-bridge
gap. No live controller, runtime configuration, credentials or real job is used.
