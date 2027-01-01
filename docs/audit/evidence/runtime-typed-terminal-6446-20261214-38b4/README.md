# Runtime 64461e46: original normalization pass and targeted build failure

Source: `64461e4619ba7baa4db130650ad1d9029bedd813`; tree: `d201b0a6f17b75d0b3395f4c58dbe97c8cb89e98`.

The original normalization job passed ordinary rustfmt, pinned-snapshot REA projection, mapping checks, all 29 REA tests and diff checks. The projection retained 0 qualified and 229 open tools.

The original build job `1a272933091-10ced-15f89` reached a normal failed terminal with durable complete output. The first mode, c703/all-features, compiled and ran 140 selected tests: **139 passed and one failed**, with 2,733 tests excluded by the declared filter. Its Cargo stage took 1,051.156967551 seconds within the unchanged 1,800-second budget. The total job took 1,084.5663797879824 seconds. This was not a timeout.

The sole failure was `hia_routes_retain_native_owner_admission_and_never_relaunch_an_existing_binding`: its source-text assertions retained older call signatures after the production path began carrying the original lock and cloning the full prepared request. The three earlier 9b5 contract/selection failures passed in this original run. New recorded-receipt and terminal controls also passed. **Default/all-features, default/no-default-features, and c703/no-default-features did not run.** This evidence does not qualify all four modes or a real Worker.

The before/after maps contain 5,433 tracked files and are byte-identical at SHA256 `9a41e54c09a7692254e2ad2965ae7311c784d9fe4472158e73d8579deb52576b`. The separate normalization source-before map records the unformatted predecessor rather than pretending it was already normalized.

## Original evidence

Small originals are reproduced byte-for-byte under `build/` and `normalization/`. `originals.tar.xz` retains all 14 original files, including all four complete source maps: 6,381,767 expanded bytes; 352,236 compressed bytes; SHA256 `12b2b9d1aeba26e591a07ae0aec21a82ccedd7dd9ff544fb4424861097155aea`.

The archival job `1a272b4ec9a-10ced-16167` read the existing originals, verified the maps against their original reports, decompressed the completed archive and compared every member with the original bytes. Root separately retrieved all eight compressed byte parts and recomputed the complete archive hash and Git blob. No tests or native business operations were rerun for archival. `ARCHIVE.json` retains exact original paths, member sizes and hashes.

The source-only retained-contract repair is a separate successor, later normalized as `0a18ffd0b057c145601a8f5b039cf58c6c723a5d`. Its independent four-mode run is separate and pending at publication; no later result rewrites this failure.
