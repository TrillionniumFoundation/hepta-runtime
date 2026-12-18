# Focused test build continuation

The exact d33da477 main built successfully in 110.061 seconds. The first nextest library-test build failed with LLVM out-of-memory after 266.996 seconds; no tests or no-default-feature build executed. Its stderr records opt-level=1 and codegen-units=1: parent cargo global configuration was not forwarded through the cargo-nextest subprocess.

Installed cargo-nextest 0.9.137 help and the official running-tests documentation expose `cargo nextest run --config KEY=VALUE`. The continuation passes the same four package overrides directly after `run`, so nextest forwards them to its child cargo. It retains the exact 660 source files, dependency lock, admission threshold, two CPUs, memory limits and 900-second per-step caps. Only unfinished focused feature-mode tests execute; the successful main build is not repeated. The child test umask is explicitly 022 as required by AGENTS. The first controller had no executed tests.

The original failure, immutable sources and old qualified binaries remain unchanged. Main binary bytes are captured before tests and verified afterward. This remains a bounded research build profile and focused regression; full development/release qualification is not claimed.

Primary source: https://nexte.st/docs/running/ . The installed version's complete help is retained as a separate original receipt; general nextest profile configuration is not substituted for Cargo build-profile options.
