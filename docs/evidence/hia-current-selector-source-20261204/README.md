# Exact source selector preflight

This checkpoint retains the complete input, observer source and output of the source-only check used for Runtime [PR #375](https://github.com/TrillionniumFoundation/hepta-runtime/pull/375). The candidate Runtime is d7498afe6257cdd4f70a0eaf382f8f442e77d526 (sole parent 902be9991f200ffe6b6d3d6a6f8394954c08fbc6); its selector names Hepta 2a03549ad6e9a6bf616a182b3888d10bdb2e134b, tree b18e30cf14f211b24b94ae4122ca40c3ac5132d8.

The original owner job 1a24052c60c-e37d-8a6b completed with exit 0, complete/durable stdout and stderr, and confirmed terminal publication. Its request digest is f501232e04fca347da3ea7f5bc09d48c5da70b64969d85f5e34abd9268abe6cf. This was a 20-second, 25%-CPU, 128-MiB source/data observation, with nice 10. It executed no native image and replayed no business request.

INPUT.json is the exact 779379-byte original stdin, SHA-256 693c3406a7b1c646503cd1205459ef2eb3ee90cfa007825bd28f3372932574a8. It includes the complete original campaign source, old and new selectors, both complete 233965-byte catalogs, and the complete 233059-byte deploy catalog. The driver selects the original campaign's pure functions and required constants through their parsed source definitions; it does not import a cached campaign implementation. The check verifies the selector replacement and complete schemas for all eleven tools.

The source child changes only the Hepta commit/tree in .github/hia-current-native-candidate.json. All 33 other root-tree entries and all 449 other recursive .github entries were compared and retained; the shared catalog stays bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26.

OBSERVATION.json includes the original complete terminal response and stdout/stderr records, plus a public projection of the launch request. Private host and transport fields are omitted deliberately; this projection is not represented as the complete private launch response. The original request digest remains unchanged.

This check establishes source/catalog consistency only. It does not qualify a release, ELF/ABI/loaded bytes, installed Rust MCP calls, adoption, rollback, cold recovery or a fresh Agent. The fresh common Rust/native workflow must provide those results for this exact pair. The prior 902/b0 campaign and both c2 GitHub cold timeouts remain their original failed results.
