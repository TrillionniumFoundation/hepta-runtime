# Exact original Runtime #636 compiled test execution

The exact original Runtime source commit
85b924cbff58002735a45a6c1c91338e5e89731f, tree
39a7305a6d13b6b2575c182531519aef2278ed92, was compiled and tested using Rust
1.95.0. The first attempt was killed during Rust compiler execution
(SIGKILL, exit 101) before any tests ran. It is not evidence of a Rust
diagnostic or a test failure.

A subsequent offline locked all-feature test build with one build job,
root-package opt-level 0/codegen-units 4 and debug symbols disabled
completed successfully. The exact original source was not edited or
replaced. This changes compilation resource settings, not the test
program or test selection. The resulting actual full library test binary
had 3,223 available tests. Three disjoint original suites were selected
and executed, with all 111 passing: ordinary search jobs 24, HIA contract
70, and HIA provider describe 17. The other tests were not claimed.

The receipt includes exact original source/compiled binary/raw log SHA-256
and terminal test rows without host-private path details.
This validates the stock Rust tests for these finite suites, not installed
native MCP route parity, cold startup, device execution or whole-runtime
production qualification.

Reproduce in the exact source checkout with its locked dependency cache:

```sh
CARGO_BUILD_JOBS=1 CARGO_PROFILE_TEST_DEBUG=0 cargo \
  --config 'profile.test.package.hepta-runtime.opt-level=0' \
  --config 'profile.test.package.hepta-runtime.codegen-units=4' \
  test --offline --locked --all-features --lib 'mcp::runtime::search_jobs::tests::' -- --test-threads=1
```

Use the actual resulting test binary to invoke
`mcp::hia_contract::` and `mcp::hia_provider::describe_tests::`
with `--test-threads=1`. No external service launch is represented.
