# One same-source root Runtime build

This is a separate official build of the root `hepta-runtime` executable for
the already reviewed combined-v2 numerical/registered source. It runs no test,
original checkpoint, graph, MCP transaction, DP, or deployed service. The
completed four new public controls and one affected v1 inverse regression are
not repeated. The root test ELF and independent five-graph observer do not
substitute for this executable.

The script admits all 34 fixed patch-source files, the complete twelve-file
numeric commitment, the original repository packaging helper and its own
frozen wrapper. It preserves the complete tracked Git snapshot, exact source
commit/tree, unchanged lockfile, full Cargo compiler JSON and stderr, compiler
version output, all command statuses and costs. The single release command is
`cargo +1.95.0 build --locked --all-features --release --bin hepta-runtime --message-format=json`.
Compilation has a separate 3600-second cap, within a 75-minute official job.
There is no configured workflow cache or retry, and no source change to obtain
a passing build. The ordinary full release/merge gates are not replaced.

Only the single non-test root compiler artifact is accepted. The existing
`scripts/package_weight_research.py::stage_binary` copies and hashes its full
bytes. The new root-only manifest does not claim the normal four-executable
release package. Full source, manifest and ELF independent readback are
required before any new registered original transaction can be admitted.

The wrapper records setup, compilation and packaging CPU/wall cost, including
failure prefixes. Command costs are included in the whole script interval.
Final receipt encoding, printing, artifact upload and official cleanup tail
CPU remain outside that interval. Unknown cleanup is never converted to zero
cost or permission to rebuild.

The future v2 transaction remains separately frozen and requires this build,
the original five-graph numeric readback, the completed public-control record,
and current owned-process identity. A successful build makes no assertion
about model quality, NDU improvement, fresh confirmation, trading return,
adoption, or deployment.
