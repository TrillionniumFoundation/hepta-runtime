# Current HIA catalog pin and four-mode helper CI

The original source `9eec79c9` failed Repository Hygiene run [49378123167](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/49378123167/job/151969023636): one of fourteen catalog controls still expected the default catalog from `45cebfd39`. The main-branch catalog had already changed in `4bc0f4e2`; that complete blob is unchanged by this repair.

The original and current catalogs were read independently. The complete old `hia_verify` and `hia_emit` result schemas are equal to the current non-Typed conditional branches. Their canonical digests, taken from the original committed catalog, are now regression controls. C703 remains the same distinct eleven-tool catalog. The current-default literal pin is updated only after this source comparison. No assertion, route, rejection, provider guard or test is removed.

The retained original local run reproduces the fourteen-test/one-failure result. The revised source passes fifteen offline catalog controls. Thirteen original method ASTs are identical; the remaining original method changes only its fixed current-default pin and explanatory comments, retaining all assertions. A new test checks the complete original leaf/ARM result contracts.

The helper workflow also covers default and C703 builds with all features and no default features, using the repository's pinned nextest runner. All four modes retain the original 45-minute per-job outer limit. YAML parsing and all six shell run steps pass syntax checks. These are configuration and offline source controls; hosted Rust and native-worker qualification remain pending on the new commit.

`REVIEW.json` retains the source lineage, original hosted failure identity and whole-log digest, exact input hashes, and the limits of these checks. The complete local before/after stderr is adjacent. The original hosted failure is not rewritten as a success.
