# macOS arm64 private Runtime public subset

This directory preserves the bounded observer that was executed against Runtime
`80ffb2e4a862ee66f6ed7d3137cd7266a39a64f3` (tree
`b61e6e8923eafb80a21dc7a6bdd3f721e6a4548c`) and Core
`82624c4070a947982595e49b49d1a428675f6dd0` (tree
`d1ad8a28295df6368492e01a6e08bb251c6fe998`).

## Scope

The observer admits a separately captured native arm64 Mach-O and its actual
build receipt, verifies every Runtime and Core source byte/Git mode/blob, and
creates a new private installation prefix. It starts the original Runtime's
authenticated HTTP MCP interface on loopback with a private credential and
configuration. The finite public calls cover discovery, a local Unicode file
read, an out-of-root refusal, disabled remote execution, and the existing
`request_start` / `request_status` / `request_result` APIs for
`effective_config` and `host_list`.

The two original completed results are read in full through bounded public
pages and compared with their exact original native retained bytes. Repeating
the original keys and restarting the controller with the same prefix,
credential and configuration must return the same original request IDs and
result bytes without creating or changing the original async bindings.
Changing an operation under its original key must be refused.

Both controllers are original local Popen children and must terminate and be
reaped. All original request/response bytes, controller streams, source
snapshots and failure reports are retained by the caller's evidence directory.
The implementation never installs a system service or changes SSH,
administrator, device, or operating-system policy.

This proves observation of **completed** requests after a controller restart.
It does not prove resumption of unfinished execution, cross-boot recovery,
remote SSH execution, authenticated ChatGPT-caller isolation, full Runtime
release qualification, an ARM HIA Native Read Worker, a Linux cgroup manager,
or a whole Worker product. Those report fields remain false.

## Pure source controls

On the configured development host:

```sh
python3 -I -B experiments/macos_runtime_public_subset_80ff_core826_v1/test_macos_private_public_subset_source.py -v
```

The 16 controls do not execute Runtime or any device. The actual retained
record fixture comes from the first native attempt, whose observer still read
the legacy unsharded directory and failed. That original failure remains
separate. The successor uses the current anchored
`request-results-v2/archive/<id[:2]>/<id>.json` layout and verifies the
record ID, exact payload length, digest, and all payload bytes. It cannot
fall back to the legacy directory or a different shard.

## Actual invocation

Run `qualify_macos_private_public_subset.py --help` for all required inputs.
Every source manifest, tree, actual binary and build report is supplied with
its expected identity. `--prefix` and `--evidence` must be new absolute
paths. The driver verifies native macOS arm64 before creating the installation.
It has no automatic retry. Its per-HTTP operation deadline remains 25 seconds;
controller shutdown retains the original six-second grace and five-second
kill/reap bound.

`OBSERVED_RESULTS.json` lists the original job IDs and report/image hashes.
Publishing this observer does not transfer the old execution result to its
containing successor tree or to a future Runtime/Core pair. A different pair
requires its own explicit source inputs, actual build and new full invocation.
