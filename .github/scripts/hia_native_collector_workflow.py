"""Exact reversible transport, observer and materializer selections.

These fixed replacements recover every original job byte. The selected shell,
filesystem and view fixture implementations form an explicit new execution scope;
original pipeline arguments, budgets, assertions and native artifact readers remain.
"""
import hashlib

BASE_SHA256 = {
    "runtime":"0365bba29a1274281b69eeaff3f1f154e9d04062401c1fecbe1324f916ba59d3",
    "shard":"0e7b330cc5147bfcb417bca76d9239e18a8df44a154aced4939cc623352bd09a",
}

CHANGES = {
    'runtime': (
        # describe both exact inverses required for the original full-byte claim
        ('# The complete original jobs below are byte-identical after replacing the one\n# Runtime source expression. The admission reader checks that full-byte claim.\n',
         '# The admission reader reverses the explicitly reviewed complete-transport\n# substitutions and the Runtime source expression, then compares every byte of\n# the complete original jobs. Original commands, budgets and readers remain.\n', 1),
        # collector output keeps exact transport SHA
        ('    outputs:\n      invocation: ${{ needs.prepare.outputs.invocation }}\n      native_sha256: ${{ steps.original_inputs.outputs.native_sha256 }}\n      prepared_sha256: ${{ needs.prepare.outputs.prepared_sha256 }}\n      prepared_source_sha256: ${{ needs.prepare.outputs.prepared_source_sha256 }}\n      toolchain_sha256: ${{ needs.prepare.outputs.toolchain_sha256 }}\n',
         '    outputs:\n      invocation: ${{ needs.prepare.outputs.invocation }}\n      native_sha256: ${{ steps.original_inputs.outputs.native_sha256 }}\n      transport_sha256: ${{ steps.transport.outputs.transport_sha256 }}\n      prepared_sha256: ${{ needs.prepare.outputs.prepared_sha256 }}\n      prepared_source_sha256: ${{ needs.prepare.outputs.prepared_source_sha256 }}\n      toolchain_sha256: ${{ needs.prepare.outputs.toolchain_sha256 }}\n', 1),
        # full-byte packaging after unchanged original seal
        ('      - name: Retain current owner admission separately from historical evidence\n',
         '      - name: Package every admitted byte using its retained original artifact backing\n        id: transport\n        run: |\n          python3 -I -B runtime/.github/scripts/hia_native_collector_transport.py pack \\\n            --runtime-source "${{ inputs.runtime-source }}" \\\n            --invocation "${{ needs.prepare.outputs.invocation }}" \\\n            --prepared-sha256 "${{ needs.prepare.outputs.prepared_sha256 }}" \\\n            --native-sha256 "${{ steps.original_inputs.outputs.native_sha256 }}" \\\n            --source "$RUNNER_TEMP/hia-runtime-native" \\\n            --output "$RUNNER_TEMP/hia-native-complete-transport" \\\n            --report "$RUNNER_TEMP/hia-native-complete-transport-observation.json" \\\n            --github-output "$GITHUB_OUTPUT"\n\n      - name: Retain current owner admission separately from historical evidence\n', 1),
        # retain complete payload plus all original upstream artifacts
        ('      - name: Retain admitted complete native evidence\n        if: success()\n        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02\n        with:\n          name: hia-native-complete-${{ inputs.runtime-source }}-${{ needs.prepare.outputs.invocation }}\n          path: ${{ runner.temp }}/hia-runtime-native/\n          include-hidden-files: true\n          if-no-files-found: error\n          retention-days: 14\n          compression-level: 1\n\n',
         "      - name: Retain complete native reconstruction map and collector delta\n        if: success()\n        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02\n        with:\n          name: hia-native-complete-transport-v1-${{ inputs.runtime-source }}-${{ needs.prepare.outputs.invocation }}\n          path: ${{ runner.temp }}/hia-native-complete-transport/\n          include-hidden-files: true\n          if-no-files-found: error\n          retention-days: 14\n          compression-level: 1\n\n      - name: Retain complete native transport observation\n        if: ${{ always() && steps.transport.outcome != 'skipped' }}\n        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02\n        with:\n          name: hia-native-complete-transport-observation-${{ inputs.runtime-source }}-${{ needs.prepare.outputs.invocation }}\n          path: ${{ runner.temp }}/hia-native-complete-transport-observation.json\n          include-hidden-files: true\n          if-no-files-found: error\n          retention-days: 14\n          compression-level: 1\n\n", 1),
        # all eight original groups use the exact derived transport wrapper
        ('    uses: ./.github/workflows/hia-runtime-original-shard.yml\n',
         '    uses: ./.github/workflows/hia-current-native-original-shard.yml\n', 8),
        # all eight groups bind the produced transport SHA
        ('      native-sha256: ${{ needs.native_collect.outputs.native_sha256 }}\n',
         '      native-sha256: ${{ needs.native_collect.outputs.native_sha256 }}\n      native-transport-sha256: ${{ needs.native_collect.outputs.transport_sha256 }}\n', 8),
        # final original collection receives exact reconstructed full corpus
        ("      - name: Download this invocation's admitted complete native evidence\n        uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093\n        with:\n          name: hia-native-complete-${{ inputs.runtime-source }}-${{ needs.native_collect.outputs.invocation }}\n          path: ${{ runner.temp }}/hia-runtime-native/\n\n",
         '      - name: Download the complete native transport map and actual collector delta\n        uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093\n        with:\n          name: hia-native-complete-transport-v1-${{ inputs.runtime-source }}-${{ needs.native_collect.outputs.invocation }}\n          path: ${{ runner.temp }}/hia-native-complete-transport/\n\n      - name: Download the original complete cold and native build backing\n        uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093\n        with:\n          name: hia-native-build-${{ inputs.runtime-source }}-${{ needs.native_collect.outputs.invocation }}\n          path: ${{ runner.temp }}/hia-native-transport-backings/build/\n\n      - name: Download all eleven complete original native shard backings\n        uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093\n        with:\n          pattern: hia-native-shard-${{ inputs.runtime-source }}-${{ needs.native_collect.outputs.invocation }}-*\n          path: ${{ runner.temp }}/hia-native-transport-backings/shards/\n          merge-multiple: false\n\n      - name: Restore every original evidence byte and mode before unchanged admission\n        run: |\n          python3 -I -B runtime/.github/scripts/hia_native_collector_transport.py restore \\\n            --runtime-source "${{ inputs.runtime-source }}" \\\n            --invocation "${{ needs.native_collect.outputs.invocation }}" \\\n            --prepared-sha256 "${{ needs.native_collect.outputs.prepared_sha256 }}" \\\n            --native-sha256 "${{ needs.native_collect.outputs.native_sha256 }}" \\\n            --expected-sha256 "${{ needs.native_collect.outputs.transport_sha256 }}" \\\n            --source "$RUNNER_TEMP/hia-native-complete-transport" \\\n            --backings "$RUNNER_TEMP/hia-native-transport-backings" \\\n            --output "$RUNNER_TEMP/hia-runtime-native" \\\n            --report "$RUNNER_TEMP/hia-native-complete-transport-restored.json"\n\n', 1),
    ),
    'shard': (
        # explicit transport profile name
        ('name: HIA Runtime Original Group\n',
         'name: HIA Runtime Original Group with Complete Transport v1\n', 1),
        # exact transport input alongside original native seal
        ('      native-sha256:\n        required: true\n        type: string\n',
         '      native-sha256:\n        required: true\n        type: string\n      native-transport-sha256:\n        required: true\n        type: string\n', 1),
        # complete original directory restoration before unchanged recipes
        ('      - name: Download the exact admitted native source and corpus artifact\n        uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093\n        with:\n          name: hia-native-complete-${{ inputs.runtime-sha }}-${{ inputs.invocation }}\n          path: ${{ runner.temp }}/hia-runtime-native/\n\n',
         '      - name: Download the complete native transport map and actual collector delta\n        uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093\n        with:\n          name: hia-native-complete-transport-v1-${{ inputs.runtime-sha }}-${{ inputs.invocation }}\n          path: ${{ runner.temp }}/hia-native-complete-transport/\n\n      - name: Download the original complete cold and native build backing\n        uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093\n        with:\n          name: hia-native-build-${{ inputs.runtime-sha }}-${{ inputs.invocation }}\n          path: ${{ runner.temp }}/hia-native-transport-backings/build/\n\n      - name: Download all eleven complete original native shard backings\n        uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093\n        with:\n          pattern: hia-native-shard-${{ inputs.runtime-sha }}-${{ inputs.invocation }}-*\n          path: ${{ runner.temp }}/hia-native-transport-backings/shards/\n          merge-multiple: false\n\n      - name: Restore every original evidence byte and mode before unchanged admission\n        run: |\n          python3 -I -B runtime/.github/scripts/hia_native_collector_transport.py restore \\\n            --runtime-source "${{ inputs.runtime-sha }}" \\\n            --invocation "${{ inputs.invocation }}" \\\n            --prepared-sha256 "${{ inputs.prepared-sha256 }}" \\\n            --native-sha256 "${{ inputs.native-sha256 }}" \\\n            --expected-sha256 "${{ inputs.native-transport-sha256 }}" \\\n            --source "$RUNNER_TEMP/hia-native-complete-transport" \\\n            --backings "$RUNNER_TEMP/hia-native-transport-backings" \\\n            --output "$RUNNER_TEMP/hia-runtime-native" \\\n            --report "$RUNNER_TEMP/hia-native-complete-transport-restored.json"\n\n', 1),
    ),
}


OBSERVER_CHANGES = {
    "runtime": (
        ("      - name: Execute every declared suite in this partition\n        id: shard\n        env:\n          HIA_NATIVE_GROUP: ${{ matrix.group }}\n        run: |\n          if [[ \"$HIA_NATIVE_GROUP\" == view || \"$HIA_NATIVE_GROUP\" == system ]]; then\n            python3 -I -B runtime/.github/scripts/hia_native_partition.py run \\\n              --source \"$HIA_QUALIFICATION_SOURCE\" \\\n              --hepta \"$GITHUB_WORKSPACE/compiler\" \\\n              --output \"$RUNNER_TEMP/hia-runtime-native\" \\\n              --invocation \"${{ needs.prepare.outputs.invocation }}\" \\\n              --prepared-sha256 \"${{ needs.prepare.outputs.prepared_sha256 }}\" \\\n              --group \"$HIA_NATIVE_GROUP\" \\\n              --export \"$RUNNER_TEMP/hia-native-shard\" \\\n              --evidence \"$RUNNER_TEMP/hia-native-partition-owner\"\n          else\n            python3 -I -B \"$HIA_QUALIFICATION_SOURCE\"/scripts/hia_native_pipeline.py shard \\\n              --hepta \"$GITHUB_WORKSPACE/compiler\" \\\n              --output \"$RUNNER_TEMP/hia-runtime-native\" \\\n              --invocation \"${{ needs.prepare.outputs.invocation }}\" \\\n              --prepared-sha256 \"${{ needs.prepare.outputs.prepared_sha256 }}\" \\\n              --group \"$HIA_NATIVE_GROUP\" \\\n              --export \"$RUNNER_TEMP/hia-native-shard\"\n          fi\n",
         "      - name: Execute every declared suite in this partition\n        id: shard\n        env:\n          HIA_NATIVE_GROUP: ${{ matrix.group }}\n        run: |\n          if [[ \"$HIA_NATIVE_GROUP\" == view || \"$HIA_NATIVE_GROUP\" == system ]]; then\n            python3 -I -B runtime/.github/scripts/hia_native_observer_pipeline.py \\\n              --profile hepta.runtime.current-source-observers.v2 \\\n              --source \"$HIA_QUALIFICATION_SOURCE\" --entry partition -- \\\n              \"$GITHUB_WORKSPACE/runtime/.github/scripts/hia_native_partition.py\" run \\\n              --source \"$HIA_QUALIFICATION_SOURCE\" \\\n              --hepta \"$GITHUB_WORKSPACE/compiler\" \\\n              --output \"$RUNNER_TEMP/hia-runtime-native\" \\\n              --invocation \"${{ needs.prepare.outputs.invocation }}\" \\\n              --prepared-sha256 \"${{ needs.prepare.outputs.prepared_sha256 }}\" \\\n              --group \"$HIA_NATIVE_GROUP\" \\\n              --export \"$RUNNER_TEMP/hia-native-shard\" \\\n              --evidence \"$RUNNER_TEMP/hia-native-partition-owner\"\n          elif [[ \"$HIA_NATIVE_GROUP\" == shell ]]; then\n            python3 -I -B runtime/.github/scripts/hia_native_observer_pipeline.py \\\n              --profile hepta.runtime.current-source-observers.v2 \\\n              --source \"$HIA_QUALIFICATION_SOURCE\" --entry native -- \\\n              \"$HIA_QUALIFICATION_SOURCE\"/scripts/hia_native_pipeline.py shard \\\n              --hepta \"$GITHUB_WORKSPACE/compiler\" \\\n              --output \"$RUNNER_TEMP/hia-runtime-native\" \\\n              --invocation \"${{ needs.prepare.outputs.invocation }}\" \\\n              --prepared-sha256 \"${{ needs.prepare.outputs.prepared_sha256 }}\" \\\n              --group \"$HIA_NATIVE_GROUP\" \\\n              --export \"$RUNNER_TEMP/hia-native-shard\"\n          else\n            python3 -I -B \"$HIA_QUALIFICATION_SOURCE\"/scripts/hia_native_pipeline.py shard \\\n              --hepta \"$GITHUB_WORKSPACE/compiler\" \\\n              --output \"$RUNNER_TEMP/hia-runtime-native\" \\\n              --invocation \"${{ needs.prepare.outputs.invocation }}\" \\\n              --prepared-sha256 \"${{ needs.prepare.outputs.prepared_sha256 }}\" \\\n              --group \"$HIA_NATIVE_GROUP\" \\\n              --export \"$RUNNER_TEMP/hia-native-shard\"\n          fi\n", 1),
        ("          python3 -I -B runtime/.github/scripts/hia_native_partition.py verify \\\n",
         "          python3 -I -B runtime/.github/scripts/hia_native_observer_pipeline.py \\\n            --profile hepta.runtime.current-source-observers.v2 \\\n            --source \"$HIA_QUALIFICATION_SOURCE\" --entry partition -- \\\n            \"$GITHUB_WORKSPACE/runtime/.github/scripts/hia_native_partition.py\" verify \\\n", 1),
        ("          python3 -I -B \"$HIA_QUALIFICATION_SOURCE\"/scripts/hia_native_pipeline.py collect \\\n",
         "          python3 -I -B runtime/.github/scripts/hia_native_observer_pipeline.py \\\n            --profile hepta.runtime.current-source-observers.v2 \\\n            --source \"$HIA_QUALIFICATION_SOURCE\" --entry native -- \\\n            \"$HIA_QUALIFICATION_SOURCE\"/scripts/hia_native_pipeline.py collect \\\n", 1),
        ("          python3 -I -B \"$HIA_QUALIFICATION_SOURCE\"/scripts/hia_native_rust_pipeline.py prepare \\\n",
         "          python3 -I -B runtime/.github/scripts/hia_native_observer_pipeline.py \\\n            --profile hepta.runtime.current-source-observers.v2 \\\n            --source \"$HIA_QUALIFICATION_SOURCE\" --entry original -- \\\n            \"$HIA_QUALIFICATION_SOURCE\"/scripts/hia_native_rust_pipeline.py prepare \\\n", 1),
        ("          python3 -I -B \"$HIA_QUALIFICATION_SOURCE\"/scripts/hia_native_rust_pipeline.py collect \\\n",
         "          python3 -I -B runtime/.github/scripts/hia_native_observer_pipeline.py \\\n            --profile hepta.runtime.current-source-observers.v2 \\\n            --source \"$HIA_QUALIFICATION_SOURCE\" --entry original -- \\\n            \"$HIA_QUALIFICATION_SOURCE\"/scripts/hia_native_rust_pipeline.py collect \\\n", 1),
        ("# The admission reader reverses the explicitly reviewed complete-transport\n# substitutions and the Runtime source expression, then compares every byte of\n# the complete original jobs. Original commands, budgets and readers remain.\n",
         "# The admission reader reverses the reviewed complete-transport and explicit\n# observer-profile substitutions and the Runtime source expression before its\n# complete original-job comparison. Selected observer source is a new scope;\n# original pipeline arguments, budgets, checks and artifact retention remain.\n", 1),
    ),
    "shard": (
        ("          python3 -I -B \"$HIA_QUALIFICATION_SOURCE\"/scripts/hia_native_rust_pipeline.py shard \\\n",
         "          python3 -I -B runtime/.github/scripts/hia_native_observer_pipeline.py \\\n            --profile hepta.runtime.current-source-observers.v2 \\\n            --source \"$HIA_QUALIFICATION_SOURCE\" --entry original -- \\\n            \"$HIA_QUALIFICATION_SOURCE\"/scripts/hia_native_rust_pipeline.py shard \\\n", 1),
        ("name: HIA Runtime Original Group with Complete Transport v1\n",
         "name: HIA Runtime Original Group with Complete Transport and Explicit Observers v1\n", 1),
    ),
}
for _kind, _changes in OBSERVER_CHANGES.items():
    CHANGES[_kind] += _changes


# This named materializer is a separate execution profile. Its inverse restores
# the complete original command; no original prepare or job budget is changed.
MATERIALIZER_CHANGES = {
    "runtime": (
        ("          python3 -I -B runtime/.github/scripts/hia_native_prepare.py materialize --source \"$GITHUB_WORKSPACE/runtime\" --output \"$RUNNER_TEMP/hia-historical-public58\" > \"$RUNNER_TEMP/hia-historical-public58-profile.json\"\n",
         "          python3 -I -B runtime/.github/scripts/hia_native_prepare.py materialize --historical-materializer-profile single-working-v1 --source \"$GITHUB_WORKSPACE/runtime\" --output \"$RUNNER_TEMP/hia-historical-public58\" > \"$RUNNER_TEMP/hia-historical-public58-profile.json\"\n", 1),
        ("# The admission reader reverses the reviewed complete-transport and explicit\n# observer-profile substitutions and the Runtime source expression before its\n# complete original-job comparison. Selected observer source is a new scope;\n# original pipeline arguments, budgets, checks and artifact retention remain.\n",
         "# The admission reader reverses the reviewed transport, observer and explicit\n# materializer selections and the Runtime source expression before its complete\n# original-job comparison. Selected observer and materializer source have new\n# scopes; original budgets, checks and complete artifact retention remain.\n", 1),
    ),
    "shard": (),
}
for _kind, _changes in MATERIALIZER_CHANGES.items():
    CHANGES[_kind] += _changes


# The original 38-case observer has a distinct explicit ESRCH source profile.
# This selection does not change a native case, argument tail or process budget.
REAL_OS_CHANGES = {
    'runtime': (('--profile hepta.runtime.current-source-observers.v2 \\\n', '--profile hepta.runtime.current-source-observers.v2 --shell-real-os-profile hepta.runtime.shell-real-os-esrch.v1 \\\n', 6),),
    'shard': (('--profile hepta.runtime.current-source-observers.v2 \\\n', '--profile hepta.runtime.current-source-observers.v2 --shell-real-os-profile hepta.runtime.shell-real-os-esrch.v1 \\\n', 1),),
}
for _kind, _changes in REAL_OS_CHANGES.items():
    CHANGES[_kind] += _changes


# This profile only selects the two copied batch fixtures. Prepare and
# nonbatch phases retain their original output and create no fixture files.
BATCH_FIXTURE_CHANGES = {
    'runtime': (('            --source "$HIA_QUALIFICATION_SOURCE" --entry original -- \\\n', '            --batch-fixture-profile hepta.runtime.batch-fixture-copy.v1 \\\n            --source "$HIA_QUALIFICATION_SOURCE" --entry original -- \\\n', 2),),
    'shard': (('            --source "$HIA_QUALIFICATION_SOURCE" --entry original -- \\\n', '            --batch-fixture-profile hepta.runtime.batch-fixture-copy.v1 \\\n            --source "$HIA_QUALIFICATION_SOURCE" --entry original -- \\\n', 1),),
}
for _kind, _changes in BATCH_FIXTURE_CHANGES.items():
    CHANGES[_kind] += _changes


# The public pipeline consumer is selected only for original prepare/shard/collect.
# Its absence preserves the existing shell-only entry contract.
VIEW_PUBLIC_CHANGES = {
    "runtime": (('            --source "$HIA_QUALIFICATION_SOURCE" --entry original -- \\\n', '            --view-public-profile hepta.runtime.view-public-pipeline-fixture.v1 \\\n            --source "$HIA_QUALIFICATION_SOURCE" --entry original -- \\\n', 2),),
    "shard": (('            --source "$HIA_QUALIFICATION_SOURCE" --entry original -- \\\n', '            --view-public-profile hepta.runtime.view-public-pipeline-fixture.v1 \\\n            --source "$HIA_QUALIFICATION_SOURCE" --entry original -- \\\n', 1),),
}
for _kind, _changes in VIEW_PUBLIC_CHANGES.items():
    CHANGES[_kind] += _changes


# Three original aggregate controls retain their original paths and writes.
# Only their explicit successful physical-source time epochs are admitted.
AGGREGATE_MUTATION_CHANGES = {
    'runtime': (('            --source "$HIA_QUALIFICATION_SOURCE" --entry original -- \\\n            "$HIA_QUALIFICATION_SOURCE"/scripts/hia_native_rust_pipeline.py collect \\\n', '            --aggregate-mutation-profile hepta.runtime.aggregate-source-mutation-epochs.v1 \\\n            --source "$HIA_QUALIFICATION_SOURCE" --entry original -- \\\n            "$HIA_QUALIFICATION_SOURCE"/scripts/hia_native_rust_pipeline.py collect \\\n', 1),),
    'shard': (),
}
for _kind, _changes in AGGREGATE_MUTATION_CHANGES.items():
    CHANGES[_kind] += _changes


# The regular pipeline selects the already reviewed materializer explicitly.
# Only these two complete workflow byte strings are admitted. The current
# wrapper continues to prove its unchanged original baseline after the inverse.
REGULAR_WORKFLOW_BASE_SHA256 = "b4091144aa2af4400bf43140f94317d57f1d1aa76770b3f663dac5b626b9ba91"
REGULAR_WORKFLOW_SELECTED_SHA256 = "6202701435ded09274efea6a1be33e09a77d3b0be82d21a7923c279c19761095"


def regular_materializer_original(raw):
    if type(raw) is not bytes:
        raise ValueError("regular materializer workflow must be complete bytes")
    actual = hashlib.sha256(raw).hexdigest()
    if actual == REGULAR_WORKFLOW_BASE_SHA256:
        profile, restored = "original", raw
    elif actual == REGULAR_WORKFLOW_SELECTED_SHA256:
        before, after, count = MATERIALIZER_CHANGES["runtime"][0]
        if count != 1 or raw.count(after.encode()) != 1:
            raise ValueError("regular materializer exact command count differs")
        restored = raw.replace(after.encode(), before.encode())
        if (hashlib.sha256(restored).hexdigest() != REGULAR_WORKFLOW_BASE_SHA256
                or restored.count(before.encode()) != 1
                or restored.replace(before.encode(), after.encode()) != raw):
            raise ValueError("complete regular materializer inverse differs")
        profile = "single-working-v1"
    else:
        raise ValueError("regular workflow differs from both complete reviewed versions")
    return restored, {
        "profile": profile, "actual_sha256": actual,
        "frozen_original_sha256": REGULAR_WORKFLOW_BASE_SHA256,
        "full_byte_inverse_verified": True, "whole_pipeline_qualified": False,
    }


def transform(kind, raw, *, inverse=False):
    if type(raw) is not bytes or kind not in BASE_SHA256:
        raise ValueError("invalid exact workflow transport source")
    if not inverse and hashlib.sha256(raw).hexdigest() != BASE_SHA256[kind]:
        raise ValueError("original reviewed workflow preimage differs")
    value = raw
    changes = reversed(CHANGES[kind]) if inverse else CHANGES[kind]
    for before,after,count in changes:
        before,after = (after.encode(),before.encode()) if inverse else (before.encode(),after.encode())
        if value.count(before) != count:
            raise ValueError("complete workflow transport substitution count differs")
        value = value.replace(before,after)
    if inverse and (hashlib.sha256(value).hexdigest() != BASE_SHA256[kind]
                    or transform(kind,value) != raw):
        raise ValueError("original commands, budgets, assertions or artifact retention changed")
    return value
