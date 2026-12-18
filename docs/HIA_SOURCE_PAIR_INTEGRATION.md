# Explicit Hepta / Runtime source-pair qualification

The active audited workflow selects Hepta
`e5bd9e42dff2d7c33f63808a5b50658c9830a492` for direct push, pull-request and
manual events. This exact source contains the default 439,593-byte catalog
`4a5af01c70c6b7ff4161b9c359698aa60c591b4f34b0904aaffcd9528c398abf`,
which is copied byte for byte into this Runtime source. It is an explicit
pairing, not a moving `main` reference or an installed-service identity.

Earlier Runtime revisions selected Hepta
`21328c9acefd6edc105cf92106026b15758ca11c` by default. That source and its
historical runs retain their original identity and catalog. The active source
pin advances with the catalog transition; no old pass qualifies the new pair.
The preceding `967184…e771` catalog stays available only for observation of
already retained original owners, not as current admission.

`hia-source-pair-integration.yml` provides a manual replay of the same exact
pair using the same qualification body from the same Runtime commit. The
original audited workflow already runs automatically for relevant changes, so
the wrapper does not launch duplicate automatic native runs. A reusable caller
must supply an exact lowercase 40-character Hepta commit ID. Both checkout
identities are checked and preserved. No additional token or secret is passed,
and permissions remain read-only.

The original Runtime build, source-admission controls, 180-second cold replay
and 3-second cleanup, language qualification, Typed prerequisites, real MCP/SSH
integration, stage outcomes and raw evidence retention remain unchanged.
Selecting a new source grants no bypass of Runtime admission or source binding.

The pair must obtain its own actual run results. A source contract or YAML
check validates configuration only. It does not establish that cold replay,
the candidate build or native integration succeeded. This existing integration
domain does not qualify the newly selected complete-pipeline source producer
by itself. That route additionally needs its actual ordinary MCP admission,
source construction, emission, restart and original-job replay gates. Full
native business Worker closure, ARM target execution and production activation
remain separate requirements.

For a subsequent source update, change the explicit active and manual pins
and retain the resulting Runtime/Hepta commit and tree IDs plus all original
outcomes. Compare the tested pair with the desired installed pair before any
deployment. Never infer an installation's source from a compatible result shape.
