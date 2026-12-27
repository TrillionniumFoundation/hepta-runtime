# Capacity v97 generational development profiles

Use a clean Hepta checkout at `0785eef9cebb818efdf88cfb31617acaeb839466`
and record the full Runtime revision and executable digest separately. Check
the pair before installing any producer.

The paired Hepta tree adds an explicit v5 text plan tool on top of
[7e09c66](https://github.com/TrillionniumFoundation/Hepta/commit/7e09c66e6487a3f5052c2eaf01d6f25d282584a2).
This Runtime integrates the previous dispatch changes on top of 92c904a
and adds [a separate read-only stdio endpoint](../experiments/hia_plan_mcp).
The existing 12 tools and language registry are unchanged.
The support manifest now includes tools/hia_plan_text.py. The ordinary
worker identity changes with that manifest. The previous pair at 4f8d507
and 1f4cca1 passed document comparison but failed cold replay. A fresh
cross-check now reconciles each support digest and all dynamic Python
and Rust source roots against the same bytes observed by the isolated
Git inspector. It does not import the selected Hepta checkout. The
explicit worker probe remains separate. Rebuild the generation chain.
The original M0 pins are independent.

```sh
python3 -I -B scripts/test_hia_source_pair.py
python3 -I -B scripts/check_hia_source_pair.py --capacity-v97-m3 \
  --hepta-root ../Hepta --observe-default-worker
```

Omitting the selector checks the original source pair. The separate
`--capacity-v97` option checks the earlier M0 pair. The three selectors
are mutually exclusive. A matching catalogue or a successful ordinary worker
probe alone cannot establish which compiler produced an object.

| Administrator selection | Required outer manifest | Internal helper digest |
| --- | --- | --- |
| module-built-classic-v9-capacity-v97-generational-object-development-v1 | module-generation-manifest.json | Omit |
| module-built-classic-v9-capacity-v97-generational-native-core-object-development-v1 | module-generation-core-manifest.json | Required |
| module-built-classic-v9-capacity-v97-generational-native-json-core-object-development-v1 | module-generation-json-core-manifest.json | Required |

Set `hia_worker.selfhost_module_profile` and bind the exact installation
using `selfhost_compiler_manifest` and `selfhost_compiler_sha256`. For
the two compositions set `selfhost_module_native_helpers_sha256` to the
paired internal bundle digest. Keep external helper selections absent.
Tool callers cannot choose a compiler installation. These profiles permit
development object generation only. The C703 build contract rejects them.

## Reproduce the chain

1. Run the pinned Hepta cold replay. Build its capacity-v97 M0 installation
   from the original cold record. Keep the original custody directories.
2. Run `experiments/hia_compiler_modules_v9_generations/run.py` against the
   M0 manifest and exact source head. Pin both generation inputs and result.
3. Run `build_installation.py`, `build_core_profile.py` and
   `build_json_core_profile.py` in order. At each stage first use
   `--interrupt-after-native` and require a refusal, reconciled storage and
   no published manifest. Recover in a fresh directory. Pin each new manifest.
4. Run both composition control suites and all three Worker qualifications
   from the same checkout. Use the independently measured word and complete
   compiler object sizes and hashes for each corresponding MCP run.
5. Use `experiments/hia_compiler_modules_v9_worker/run_mcp_qualification.py`
   with the exact `--worker-profile` above, the selected outer manifest,
   both source revisions and the newly built Runtime. Keep private roots,
   transport logs and launch identities local. Preserve every refusal.

The retained generational profile names are for their original source pairs.
They never select the new generation by alias. The Rust and Worker enumerations
span several source generations and have different historical entries.
Admission requires a selection supported by both sides and verified against
the actual source and installation. A positive result on one profile cannot
qualify another, authorize executing generated objects or activate a service.
