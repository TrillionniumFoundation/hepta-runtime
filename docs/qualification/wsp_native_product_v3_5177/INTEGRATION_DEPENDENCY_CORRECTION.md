# WSP integration dependency closure correction

The actual full source qualification of commit `ec83b5071a8e75750a6e7f17db29f28dbb9244e9` passed its first two gates and failed `cargo check --locked --all-targets --all-features`: `staging_store.rs` references `weight_artifact::preview_with_roots`, which the integration omitted. The earlier component build and authenticated canary do not imply that the incomplete public source commit compiled.

This change restores the exact 21-line descriptor-bound preview helper from the source used by the actual successful component build. The complete file is 20,616 bytes, SHA256 `625c21fdfa70ebd8c316b217277fa6bb84ecfe5dc63210997cedd8448168b8e9`, Git blob `40e5420eee9bae08165f72d4fe7901614fc67d30`. The helper opens the configured confined source descriptor, checks its tensor layout, computes the planned target hash without publishing, rechecks metadata, and verifies the whole original source hash.

A separate read-only comparison joined the actual compiled source snapshot (`3868477fe15ffbf4cd4bde38f93a92325e25303ddcaf722e876a73dea6ed4ca0`) to the actual public checkout manifest (`f4eeae318f1ed31da1cb37b4f345a1f88eae2118d6ee801ba0d5686edd6176a5`). It compared all 532 paths under `src/` plus Cargo and build configuration candidates. This helper file was the only difference. Source qualification will therefore compare this complete inventory, rather than only the selected WSP module list.

The failed full-CI result is retained: 13,311 bytes, SHA256 `61316e3a203884dddbb3a11ee07e8044e477ef259561ca29f29052f71a4a525a`; all owned descendants were reaped. The corrected commit still requires a new complete run of the 19 current workflow gates. This record makes no model-quality or production adoption claim.
