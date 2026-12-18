# Composed SDK, input and real HIA transactions: retained development observation

The actual run of source commit 3e2c6306c4b306a0a0671866bd75366cb3bac93f completed 18 tests with 415 native calls. Native components were SDK 46, HTTP session 46, complete input schema 42, journal 159, slot ledger 21, slot-result owner 25, complete output schema 34 and MCP reply renderer 42.

The immutable original report is 968,464 bytes with SHA256 81a2706c69384d648c918eac9b66bf33001199ceb68590d571971157370b1d91. Durable job 1a286f4bc0b-774e-3f7f succeeded with exit 0, empty stderr and complete logs. The 350.0628683450632-second whole request includes source/producer custody; each native call retains its original memory, CPU, wall and cleanup boundaries.

The complete native reply bytes are compared independently for 34 business responses and eight input-schema diagnostics. Two SDK/HTTP early refusals check identity and error/code only. The implementation would stop before an outer reply on a business-adapter exception; this particular report records zero such branches. It does not claim a complete response for every possible request. Sixteen original transaction methods remain unchanged. The original direct-API rejection case is explicitly excluded because the earlier MCP input-schema boundary differs; ten MCP refusal cases instead prove zero journal/ledger/result dispatch and unchanged SQL.

All actual input/output/workspace and SQL snapshots remain at desktop:/home/qian-qi/hia-full-a205-slot/full-v3/composed-protocol-native-v1. This report upload contains the full original report and its exact pins; it does not contain those separate raw files.

The observation uses the original 98d/515c development lineage. SQL and object transport and the inner business envelope remain hosted. The ordinary dispatcher and audit owner, durable worker, current-source cold chain, public/default route and old-stack removal remain separate gates. The new 05d compiler chain is not inherited by this old report.

The retained test suite has no expected-failure annotations. A successor gate now captures the actual unittest result and explicitly rejects skips, expected failures, unexpected successes and a changed test count. That additional gate was not part of this original 415-call observation and is not retroactively asserted here.
