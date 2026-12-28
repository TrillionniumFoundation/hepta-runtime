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
