# Bind Runtime bootstrap execution to admitted source bytes

The acceptance and published-job lifecycle loaded their initial custody helpers before admitting the full Python source inventory and private cache. They compared each `.py` file against Git, then reopened it through `SourceFileLoader`. A timestamp-valid foreign `.pyc` therefore executed even under `python -I -B`; a pathname replacement after the comparison also changed the executed code.

Both bootstrap loaders now compile the exact byte buffer already compared with Git. Full source inventory and cache refusal remain unchanged. The original workload, installation, terminal witness, source pins and time budgets are unchanged.

## Actual Desktop controls

The baseline at `2de659c36f5e2fdec6713fe14f32c2ce2037286f` failed both substitution controls for each loader (four failing subcases), with the ordinary changed-source refusal passing. The baseline stdout/stderr and durable failure are retained separately.

The corrected sources passed all 33 acceptance controls in 3.435 seconds and all 21 original lifecycle controls in 0.372 seconds. The lifecycle suite retains its real Linux lease barrier, pidfd ownership, pipe custody and original deadline controls. The complete logs and actual job identities are recorded in `report.json`.

These controls qualify the source-loading repair. They do not replace the full same-installation MCP, cancellation and recovery campaign, which remains separately gated by the actual native Worker launcher.
