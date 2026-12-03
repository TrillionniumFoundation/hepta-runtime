# Actual private MCP attempt: context wall budget refused

The full report and complete wire journal are stored as lossless gzip files.
Their uncompressed bytes and SHA256 values are recorded in GZIP-INDEX.json.
Both streams were fully decompressed and compared with the original bytes before
publication. This transport does not change the original report format.

Original product sources remain D6 c981ee2e9a51406803735c230177321c5cdf59b4
and R6 79cd6acdc6a412152a8fc80cc12097d1122a57f0. The diagnostic service and
new bootstrap entry were normally produced and separately pinned. This is a
mixed component and cannot qualify the original E installation.

ROG job 1a23c067605-e37d-4f83 completed with report status HOLD.
There are 23 original tool results: 22 completed and one rejected.
The completed results include real verification, emission, and evaluation.
hia_adopt returned E_HIA_BUDGET: context total wall budget has expired.
Rollback and cold recovery were not reached. No model was called.

The second hia_context is the baseline-bound context. Its original
max_total_wall_ms is 600000. Calls after its completion consumed
597.477021266 seconds through evaluation, then another 52.457666443
seconds through the rejected adoption. This is not a reason to increase the
budget or to replay the rejected business key in a new context.

All 23 actual worker jobs reached witnessed native exit zero with complete,
durable output and no native timeout. The adoption refusal is a semantic budget
refusal, distinct from an executable crash. The observer retained no cleanup
errors. Every original result and durable job binding is in the full report.

The summary's first transfer writer appended a literal backslash-n and produced
invalid derived JSON. That transfer-only failure remains recorded by exact
hash. SUMMARY.json here is the independently corrected derived summary;
the original report and journal were always preserved byte-for-byte.

Original paths:
- /home/qian-qi/HeptaRuntimeTasks/hia-E-bootstrap-mcp-component-20261203-2c4ada-v1/mcp-v1/report.json
- /home/qian-qi/HeptaRuntimeTasks/hia-E-bootstrap-mcp-component-20261203-2c4ada-v1/mcp-v1/calls.jsonl
- the same task root's preparation-v2/private/controller-state/jobs
- the same task root's preparation-v2/private/owner-state/jobs

The context budget, native child limits, verification requirements, and all
original failed reports remain unchanged. Further work targets the repeated
worker startup cost and must ultimately pass the whole original tool and cold
recovery sequence.
