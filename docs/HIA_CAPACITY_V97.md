# Capacity v97 development profiles

This opt-in route targets Hepta `13e44015971731d0e0e2efe6ef74fc8e868eb507`.
The existing default pair remains pinned independently. The catalogue alone
cannot identify the compiler. Compare the exact source and worker identity first.

```sh
python3 -I -B scripts/test_hia_source_pair.py
python3 -I -B scripts/check_hia_source_pair.py --capacity-v97 \
  --hepta-root ../Hepta-v97 --observe-default-worker
```

Run these checks against a clean checkout. They do not select an installation.
The same commands without `--capacity-v97` require the ordinary Hepta pair.
Only an operator can select a producer in the installed worker configuration.
Both routes require the installation manifest path and its matching SHA-256.

| selfhost_module_profile | Manifest | Native helpers SHA-256 |
| --- | --- | --- |
| module-built-classic-v9-capacity-v97-object-development-v1 | module-manifest.json | Must be absent |
| module-built-classic-v9-capacity-v97-native-core-object-development-v1 | module-core-manifest.json | Required |

Generate the two installations with the pinned Hepta checkout's
`experiments/hia_compiler_modules_v9_worker/capacity_v97` harness. Use that
checkout's own unmodified cold replay and source checks. Record the ordinary
installation before composing the native core. Run admission, bridge, core and
worker controls on fresh outputs. Use each worker's own word and complete
object hashes and sizes as independent expectations for
`experiments/hia_compiler_modules_v9_worker/run_mcp_qualification.py`.
Pin the exact Runtime revision and the newly built binary in the run record.
Keep settings, identities, logs and temporary roots private.

The expanded limits are 160 functions, 1,600 blocks and 10,240 operations.
The module identities change even when a selected object or owner image matches.
The two names above are rejected for the retained 82f8 contract. They do not
add a generational native JSON profile, authorize launching generated objects
or change a production deployment. Treat a missing helper, a mixed installation
or a receipt from another profile as a refusal. Rollback selects the complete
previous source and installation pair with fresh qualification records.
