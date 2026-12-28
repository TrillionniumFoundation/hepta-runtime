# Private Pair8 static publication qualification

Use the existing `tests/hia_pair8_mcp_integration.py` qualifier with the single option `--worker-checked-publication`. This selects [a dedicated research fixture](../tests/fixtures/hia_pair8_publication_source_pair.json) for Hepta `13b28c2ba8c200857fb09fb52980a4f213642c78`. It preserves the default source pair, catalog, release selection and all three previous qualification scenarios.

Run only in an authorized temporary [private loopback environment](HIA_PRIVATE_LOCAL_SSH.md). Select the independently verified Runtime binary digest and the exact clean Runtime commit containing the fixture. The output must be a new directory under the authorized private workspace, outside both source trees. Use the selected Python environment with the Hepta proof dependencies.

```sh
python -I -B tests/hia_pair8_mcp_integration.py \
  --runtime "$RUNTIME_BINARY" --runtime-source "$RUNTIME_SOURCE" --hepta "$HEPTA_SOURCE" \
  --expected-runtime-source "$RUNTIME_COMMIT" --expected-runtime-binary-sha256 "$BINARY_SHA" \
  --expected-hepta-source 13b28c2ba8c200857fb09fb52980a4f213642c78 \
  --environment-profile private-local-ssh-v1 --allow-private-local-sshd \
  --private-local-root "$PRIVATE_ROOT" --output "$NEW_OUTPUT" --worker-checked-publication
```

The qualifier retains the first 14 Worker owners, both issued Core programs, their proof and the independent local ELF checks. It then uses the second isolated fixture to register and read back two packages through six Worker owners, obtain one successful review and one correlated refusal, and replay both original review processes. The qualifier requires the original terminals and closure of both fixtures before the local publication step.

The local CLI reads the original verification receipt, the original review request and stdout, and both Worker stores. It must reject a different Core receipt digest and a modified report with a recomputed digest before creating the selected output. It must then publish the exact original package and recheck it with the same proof inputs. The qualifier compares the complete typed result against discovery, the tool records, both Core snapshots and the verified package. An expired original context fails the run.

Retain the complete private output, including `static-publication/`, the journals and `report.json`. The 14 checks cover a static package only. The ordinary Worker has no checked execution profile in this fixture. No image is loaded or executed, no slot is changed, and no production deployment is authorized.

The inert controls run with `python -I -B tests/test_hia_pair8_worker_publication.py`.

## Add the ordinary Worker build and dedicated Pair8 native proof

Select the [native fixture](../tests/fixtures/hia_pair8_native_source_pair.json) for Hepta `f28961aebb93b4eedc4ccf6534a79ef09e1e5b6e`. Use the same private loopback prerequisites and a fresh output directory. The host also needs GNU ld in `/usr/bin` or `/bin`. Use only the explicitly reviewed installation. The original release, catalog and earlier four qualification selections remain unchanged.

```sh
python -I -B tests/hia_pair8_mcp_integration.py \
  --runtime "$RUNTIME_BINARY" --runtime-source "$RUNTIME_SOURCE" --hepta "$HEPTA_SOURCE" \
  --expected-runtime-source "$RUNTIME_COMMIT" --expected-runtime-binary-sha256 "$BINARY_SHA" \
  --expected-hepta-source f28961aebb93b4eedc4ccf6534a79ef09e1e5b6e \
  --environment-profile private-local-ssh-v1 --allow-private-local-sshd \
  --private-local-root "$PRIVATE_ROOT" --output "$NEW_OUTPUT" --worker-native-refinement
```

The first fixture now owns 22 ordinary Worker calls. After the original 14 calls, Rust stdio MCP routes `hia_emit` and `hia_verify` to the Worker, then reads both receipts, both binary artifacts and both verification records. Restart must return the same responses, owners and terminals. After cleanup, the client checks the supplied ordinary ELF bytes under the version 3 Safe Core checker and replays all five queries.

| Owner | Evidence | Boundary |
| --- | --- | --- |
| Ordinary Worker over MCP and SSH | Shared object, final ELF, build receipt, verification receipt | Encoding rederivation succeeds. Its version 1 machine profile returns `unsupported` for the v9 candidate. |
| Independent local client | Same ordinary Core, object and ELF, checked with the explicit version 3 profile | The client retains a separate proof. The original Worker result stays unchanged. |
| Local Pair8 operator | A distinct eight-byte entry for the same candidate, new `hia_emit` build receipt and `hia_verify` native proof | This dedicated build profile runs locally after the two fixtures close. The supplied object and image must match the reviewed package exactly. |

The second fixture still requires six upload/readback owners and two Worker reviews. Both fixtures must close before original-proof publication. The dedicated Pair8 CLI uses the pinned linker from the local build. Recheck uses an empty executable search path. Both receipt pins must independently reject a mismatch. Preserve the private output, including `ordinary-native/`, `static-publication/`, `native-refinement/`, both journals and all original terminal files. These records are sensitive. Only a redacted summary should leave the qualification environment.

The 18 checks cover static builds and proofs. The qualifier never loads or runs the supplied images, changes a slot or enables deployment. Run the inert controls with `python -I -B tests/test_hia_pair8_native_refinement.py`.

## Select Worker validation of the ordinary Core v9 image

Use the [scalar v9 fixture](../tests/fixtures/hia_pair8_scalar_v9_source_pair.json) with the same private loopback prerequisites, a fresh output directory and this separate selection.

```sh
python -I -B tests/hia_pair8_mcp_integration.py \
  --runtime "$RUNTIME_BINARY" --runtime-source "$RUNTIME_SOURCE" --hepta "$HEPTA_SOURCE" \
  --expected-runtime-source "$RUNTIME_COMMIT" --expected-runtime-binary-sha256 "$BINARY_SHA" \
  --expected-hepta-source eb7e69615c0e1ff69a407d1ca4516ad9808f4aef \
  --environment-profile private-local-ssh-v1 --allow-private-local-sshd \
  --private-local-root "$PRIVATE_ROOT" --output "$NEW_OUTPUT" --worker-scalar-v9
```

The first fixture keeps all 22 prior operations, including the ordinary v1 refusal. Ten additional Worker calls read the issued static profile, request only `lowering_refinement` on the original build with `validation_scalar_v9`, and read the receipt, evidence, assumptions and five SMT queries. Restart must retain all 32 original owners and replies. An MCP replay checks the retained operation. It does not imply a second Worker process.

Once that private fixture closes, the client independently checks the exact ordinary Core, object and ELF with v3. The two new checks require the issued static proof and agreement with the client on every query byte, solver identity, original build, image and modeled result. Preserve `worker-scalar-v9/` alongside the other private evidence. The second fixture and the separate local eight-byte Pair8 build keep their original boundaries. These 20 checks confer no execution, adoption or deployment authority.

## Bind a frozen ordinary baseline to the retained Pair8 build

Use the [frozen baseline fixture](../tests/fixtures/hia_pair8_baseline_source_pair.json) in a fresh private workspace. This explicit selection includes the scalar v9 checks above.

```sh
python -I -B tests/hia_pair8_mcp_integration.py \
  --runtime "$RUNTIME_BINARY" --runtime-source "$RUNTIME_SOURCE" --hepta "$HEPTA_SOURCE" \
  --expected-runtime-source "$RUNTIME_COMMIT" --expected-runtime-binary-sha256 "$BINARY_SHA" \
  --expected-hepta-source ad61c55263e033cf19234b91b07d6ec60f0ba11a \
  --environment-profile private-local-ssh-v1 --allow-private-local-sshd \
  --private-local-root "$PRIVATE_ROOT" --output "$NEW_OUTPUT" --worker-frozen-baseline
```

The first private fixture retains all 32 prior operations. It then uses the original two Core pages, the release objective, the single `calculate(0,0)` workload and a fixed budget for a new ordinary context with the original base program frozen. Rust MCP routes five input uploads and seven operations for the context, two admissions, equivalence, baseline admission proof, canonical build and explicit v3 refinement. Eight reads retain the new evidence, build receipt, object, ELF and three distinct query pages. Two additional query references must exactly match the earlier pages. Restart must return all 52 original owners and terminals. The second fixture retains its six ordinary owners and two package reviewers.

After both fixtures close, the client checks the baseline ELF independently, compares and replays all five queries and retains the originals under `frozen-baseline/`. With an empty executable search path the local CLI rechecks the earlier specialist build twice against the original Worker context. Each wrong equivalence, build or refinement receipt pin must fail separately. The 23 checks preserve the earlier version 1 report and add a separate version 2 preflight. The latter binds both Core programs, receipts, ABI, frozen inputs and proofs. Evaluation, loaded bytes, adoption and future calls remain outside this static qualification. No image is executed and no release policy changes.

Run the inert controls with `python -I -B tests/test_hia_pair8_baseline.py`. Keep the raw records private.
