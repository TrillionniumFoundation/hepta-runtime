# Explicit Hepta / Runtime source-pair qualification

The original audited workflow directly selects Hepta
`21328c9acefd6edc105cf92106026b15758ca11c`. Its historical results and direct
push/PR/manual behavior retain that source. A successful run with that source
does not qualify a different Hepta revision.

`hia-source-pair-integration.yml` calls the same qualification body from the
same Runtime commit, selecting Hepta
`e5bd9e42dff2d7c33f63808a5b50658c9830a492`. The input must be an exact lowercase
40-character commit ID. Both checkout identities are checked and preserved;
the caller does not use a moving `main` reference. No additional token or
secret is passed, and permissions remain read-only.

The original Runtime build, source-admission controls, 180-second cold replay
and 3-second cleanup, language qualification, Typed prerequisites, real MCP/SSH
integration, stage outcomes and raw evidence retention remain unchanged.
Selecting a new source grants no bypass of Runtime admission or source binding.

The new pair must obtain its own actual run results. A source contract or YAML
check only validates configuration. It does not establish that cold replay,
the candidate build or native integration succeeded. This existing integration
domain also does not prove full HIA business Worker closure, complete-pipeline
product selection, ARM target execution, or production activation.

For a subsequent source update, change the explicit caller pin and retain the
resulting Runtime/Hepta commit and tree IDs plus all original outcomes. Compare
the tested pair with the desired installed pair before any deployment.
