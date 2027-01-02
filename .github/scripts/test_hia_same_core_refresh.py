#!/usr/bin/env python3
"""Explicit same-Core metadata controls; no owner, SSH, Worker or installer starts.

Twenty-one local metadata controls exercise the new profile. Four source cases
are run only by the normal complete provider invocation and read its real Git
checkout and original checkout receipt. Historical 21/50 tests keep their old
source contexts and are independently executed by their original workflow steps.
"""
from __future__ import annotations
import ast, base64, copy, hashlib, importlib.util, json, os
from pathlib import Path
import sys, tempfile, types, unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[2]
HERE=Path(__file__).resolve().parent
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module
factory=load('_same_core_factory',HERE/'hia_cloud_source_pair.py')
checkout=load('_same_core_checkout',HERE/'hia_cloud_checkout.py')
gate=load('_same_core_additional',HERE/'hia_main_source_controls.py')
RETAINED_FUNCTIONS={'hia_cloud_source_pair.py': {'require': '1b719f94b8207df3f0887702338f5dfd1e2fdbf618ffea36e3da4444ca8af06b', 'encoded': '97f8f9e696705e10e34bfb68c41d357c9b9aa3e85c7e2c40dc592ac469958a6c', 'pin': '6571245e9b20f5f29ac38c07c392cc34394361bef87a20fe02020f7cba568222', 'blob': 'cbbe038f160fba14e15a280b377426cafc17bf3cfd7ff75930ea4dc8e4404082', 'physical': '816eda3859681ed0f5cd0933303d06bf00c179a0dbe80ed54cbb796229edc881', 'create': '6d7e25c79235eef813ad895fdacfbd878718e46d7a0482e5c079398a7dc46f2c', 'load': '271172a8d42e1b580f81492f130107a485b51498ff52023e06739d9669a62d0c', 'remaining': 'b03ac63126ed917d55c28df1494d1b8c3f467e136b4e49c0d2926b02f0095be7', 'git': 'a7df9988e22ab87ebecce6f0d55bf0f385a82f4e2610a53e886f0a4512bc3ea2', 'tracked': 'cf46eac65a1f12432d619f0d4dd89c32c84c37893cba0345d1b83b8e452f51f9', 'snapshot': 'f4a0043bb879f2e94b9a430c8242c3bbfb54e2c006fdc528d9c2ef310191adc7', 'allowed': '7f4a24923514508f52d5acddd2de670a82b241ed8b5e70c2af4ae650216e82f4', 'project_arm_sources': '8980d8bb218d8ce3a59d9eb6a042feef277e67b98ca2053309fd07ef9db2b09a', 'project_arm_qualification': '381e432094485697ebfd2e014dfa19b08954821eb9d0f4e1238791518cb39b54', 'command_environment': '5ef8f6686017fef17cad7dd7504cb007929740efaece3b49c7016d6e25c670ac', 'run_command': '6e1e898f91f66df562c1b1e3e1536ca5f5c999da71d83a88df0cd834ed9f0412', 'child_generate': 'a5a43438a0fc340587d96bedd8aad962057d219c11d4f767ced9eefc4fd468ce', 'child_controls': '52c18e33f96d5abf3d48c4d820def8dc2b65b5046ebe0d71faf67d5ca43ca8cc', 'check_control_output': '699c86d0206f17a7c8df3ca44c4ddbb112ec69e4df586a33bfca7401399d0c77', 'run_source_control_commands': '7fcbea9b3d0ca190c43f6a0317593cd9dc6400048f47c8ee79a9448b2cab07d1', 'child_source_controls': 'c93a41c5cd5c9fad1a55f81a2d166e228f2053274fabe9b9786531c355907519', 'emit_generation_originals': 'aefc7897ff4348bce005b3fc99817a1c1b214413316cc0926a7251c08d4ce77d', 'original_source_check': '5d58d46e2626bf57e8b09436019add9b7a4d4663e8e4ff8e8dac94ee582847fe', 'outer': '85d278171091ae14d593c8a56992a92652e40e7bbc64d5d0901be016b570b127'}, 'hia_cloud_checkout.py': {'require': '1b719f94b8207df3f0887702338f5dfd1e2fdbf618ffea36e3da4444ca8af06b', 'pin': '887a22662c9775bae09027d91582d0545c67f85adb04c694f110635eea5e745f', 'remaining': '8a71789a6b9a421d7c670ed58804dd15cf80f84697cf7c619c463848e6db4683', 'read_source': '6606881469cf67b40ce15bb99685ea46b16ecf5b51ed32048cafe437e4626ab3', 'factory_constants': '399420418d1dd6d9d05a0877f9eab7b88ce9fc4ba8f68e3d7a92df481ce03a2e', 'parse_commit': '9d0781aa01494b773b49ce408534f0d50c5f1937372855c431f7371564b250b0', 'verify_prefix': 'bbe369471a133daa347a5e9ace4e111a4bd78026f890f569e3a5da989102f322', 'verify_shallow': '968e6d957a868e4e873005fa0a0ffacab130e44b92e7e6ce9ca77988bb0cdadc', 'verify_merge_configuration': '6c042f85e3d365569e2043f4b29d86e191396f2507f958eeb50c1cec1885421c', 'verify_merge_prefix': '7b46e38a7d83903a293e1ae7ff624071e7597c39dd7f9bccb58d796e83c9c803', 'verify_merge_shallow': '98c603fb3de892f3b598c5431e8a9c260dde9a46f2e9b1dc9a21ecef0abcf736', 'verify_history': 'e52b49bc2e8ed178093fa412cf9400552cbba5c8d88830f51ad910397cbc2f95', 'verify_path_rows': '1ae9eee5a3d87160c70351f620551300d592670082697e823144081d492e0337', 'refuse_overlays': 'cb87e1b8cb9868587a429fb742d7e21c6d90d398709636409d6be912481d37a8', 'main': '373c3368787a650344c3b9d68bfeb7b6c894d0ade43d9fa4b86c676a772ecee9'}, 'hia_main_source_controls.py': {'require': 'fc9c460a88e379e9e6c574508a783d50244a1f835febf1f7e228fd1efc323777', 'encode': '9d33a0a0077bde6e47c32bb7ffa63e5bbdb3fd2da656a579fbf5133481b0f90a', 'unique_object': '48e45203c7fadafbc4da91f3d58687b2601a8899b164d2c0e278a699d49eeae1', 'decode': '7dfdb6b2caf67b8025c415c80972275f15aa5b4e2ac28bce4879239a19910b15', 'pin': '2b0dbc266a24c684b1cd2047d1daeb27536350ecef70e0ad96213686bbe052a7', 'native': '738212962f8d41a28d62733acaceacc9690e07a8721521623c87ce6c018be60b', 'regular': 'be51ee4bcc512ce626b4c6c4f17ef8d19b7e19dc5529bb58013ab17354b1890a', 'write_new': 'dee9fd5a42ae05ed0249429e0099a84d22171c6d67f4a8577b3a87ae9dc24f9c', 'load': 'a2911835578687aeb6c6d91b13abede6340bdab1df7927be34898df94da04589', 'remaining': 'eb1ac9a8b43ef1559a1f8628b328e6975941710116556feb0c05e367f7030f89', 'ordinary_path': 'd45c52098f8b204792a6d3fb90744060e00bb404fbb17b199d96f7a2f8dde9d3', 'checked_source': '48c13986a5c8008a0e6be14eeed7e2be1c1194e66703257ea6a2e0705bb48de5', 'git_environment': 'a475672a3134d8b8debeb201b8ad621a662881decf697f8d48fa241c8ff46a86', 'git_read': 'eba8a6c31b474a958839b09d5c6c560966b19326f2fc9c1271a97814655b223d', 'tree_entries': '5a80c30702fd563b63debb3f7909e3b52d2823d8dea88a82c61a546e0b8c8660', 'unpack_exact_tar': '30eca2dc0790ee31a3638264c8b09c84f4bca66feab7649f318d25585a8e6c5b', 'tree_inventory': 'd654ee13f1933cd6ac8675c54613c0b675b6f632dbae573643d998259c7f919c', 'checked_config': '1a2d3323d18c29158798ef5100cc7ec27ad1126a920c322dcf709f7e58eda886', 'observe_suite': '4979e359f60ac65fcd85235708fb7202d6fcb0aba1786dbcec41d683b95ca06b', 'admit_events': 'ac21c1c4b353c3f0506ebf1bc4f08cb68f978840044fa911bfb58e51f4fd395a', 'suite_plan': '18fb8e1052dbcb7caa64d9f29a8974becd8558ceef9c11f8bfbb934fd6e8622b', 'run_suite': 'a62c84dc7222752bb206e14e66dba0db7457cdc48798cca8c86b11e2915b5dd4', 'run_all_suites': 'f5ded817b529d220f9c8558480c9ddaa4091706539bd1103357716eadbbdf685', 'prepare_views': 'dc955176cd4d162510b42e156724a86d5d8d5460f69b6b14fe84a36f3310961c', 'child': 'cdd2ac8795b7c84f1af2095427c6268df2f9537427073e31c2b822177e86af81', 'dynamic_dependencies': 'ed3e5167c50ce0717d8fbdd1add7a78ff33a2f302497824f79c9bd1a0fb9c9c9', 'publish_report': '213f7ae6d364153d8eb14794b09a5654ce9d675a4c993abd865badee939e6b42'}}
ENV_METHODS={'CloudEnvironmentTests.test_exact_observed_key_projection': 'e088146f2c249a46b00c119e0f30d91ea124ff6a2e76bd5471eb5f80a26fcc42', 'CloudEnvironmentTests.test_original_guard_rejects_observed_environment': '0946ec93430c5d8923c9aae72dc6b37428785befec321caf9f16c62988ff4a66', 'CloudEnvironmentTests.test_projected_environment_passes_original_guard': '71d9f05a4d82ee3d668884bf15450dfaa1c108688ec1f8c4f37587cfbf0de942', 'CloudEnvironmentTests.test_other_override_remains_refused': '0e2c81d3465dd710159a3643870efb46adceb4e6078f87b647596e55e8094bcc', 'CloudEnvironmentTests.test_actual_child_receives_projected_environment': '89437d09917d0eb8df445e555f00e5ce9705a7b10eaf3724ff445c2ad63f3506', 'CloudEnvironmentTests.test_arm_source_projection_preserves_complete_original_code': '8299f12f40bb658f96c0af88a4136249e0bde6e587b02f32dfafffd782b91ddf', 'CloudEnvironmentTests.test_arm_source_projection_refuses_mutated_preimages': 'ccec3ade4bf10ed46aac6e7a668b9da3a7e6b1135997371e8810f3518c7c6c98', 'SuccessorSourceIdentityTests.test_successor_projection_preserves_the_complete_current_sources': '131679e123cb997086baecfffba2492f9827b21ecdfba972f849302bf58199d3', 'SuccessorSourceIdentityTests.test_successor_projection_refuses_modified_current_preimages': '723227b3cc09657dcf878a4b702281bfa88d8880709022439c1ee74de0192c30', 'CurrentBaseSourceIdentityTests.test_current_base_projection_preserves_complete_sources': '6b1088b6d6892285d7e47b264ba4612ef35a7b198599f2172748187fd6ef8723', 'CurrentBaseSourceIdentityTests.test_current_base_exporter_mutations_are_refused': '5ede95cd448726ce0045ac7d37be80e4c62fc56170ddbe561739dc6990dac126', 'CurrentBaseSourceIdentityTests.test_current_base_qualification_mutations_are_refused': '7b02e402e85994be5958eafdd029f092a44d2cc3a904c2ceee94a67a732c06e8', 'CurrentBaseSourceIdentityTests.test_current_projection_refuses_retained_preimages': 'b9ebe3d4937d2c6eeac7c057fb96d190c1ec9e3b5e7e16324fb30ff8f974f91f', 'SourceControlConcurrencyTests.test_four_real_commands_overlap_and_all_original_results_are_checked': 'c2bc49b16a29a4967f9da201d99f8de47f985f87bb26bf9e02cf4c39b8e8e0ea', 'SourceControlConcurrencyTests.test_one_failed_group_still_waits_for_the_other_three_original_commands': '11e7a31a165bf9ec77fdc202a229d3f92fba7e35436481d8b21648cafcc72d58', 'SourceControlConcurrencyTests.test_every_failed_exit_and_wrong_natural_count_is_propagated': '8cdab47cb8826875e30d26794ef72b32e88ffdf5939acf23edacd8e5646b6472', 'SourceControlConcurrencyTests.test_same_absolute_deadline_bounds_all_four_real_commands': 'a9d0e1cc9b1b9051b561b2b939e02869d3af5d08fd6beff7e534a2a4bd5e0017', 'SourceControlConcurrencyTests.test_expired_deadline_starts_no_subprocess_and_does_not_gain_a_new_window': 'cc53f17152c0928ac25531c924596a57f5099f2c275b51d67e553cebcc4449b7', 'SourceControlConcurrencyTests.test_successful_count_checks_still_require_final_before_deadline': '25f5b3ca6ff14bd7031cbd63fbacadb1d8271a3d123034c15ca73b341d512b3a', 'SourceControlConcurrencyTests.test_preparation_precedes_exact_four_group_handoff_and_failure_stops_it': '776bc72b6b6a0aa41629bc347b9f26e91c8b454239f78f46843c73d6dda81d26', 'SourceControlConcurrencyTests.test_duplicate_or_missing_labels_cannot_launch_a_partial_control_set': '20e21c6d11dba6f7a16dbb25335b32205419a505546af3cecd0ecc245bf91192'}
ANCESTRY_METHODS={'ProductAncestryCheckoutTests.test_missing_parent_prefix_is_refused_without_changing_the_seed': '3b25006cf1eec5802dacb517c0a131e3957c86c698c9d9ea72caa1144534ab13', 'ProductAncestryCheckoutTests.test_complete_parent_prefix_runs_the_unmodified_author_and_check': '272da638575311c575d26678e7f635fee828003db1a853f7fb7c225174719fe5', 'ProductAncestryCheckoutTests.test_generator_checkout_supplies_history_without_changing_owner_limits': '4fd33e60b0122dabbfd45dbac11ec929ae81a4b9d7490d5d3b8c201eb09b9fdf', 'ExactCheckoutProfileTests.test_current_exact_profile_inverts_to_complete_legacy_workflow': '31a77bcc82bc716bcdced863c371b5e4d4546855c47778cb8028b030a1b96798', 'ExactCheckoutProfileTests.test_all_five_actual_historical_blobs_and_three_commits_are_bound': '323083e7264a13feb67db0f0b1d0664e401d48222119f0040b86d35475f8b2e1', 'ExactCheckoutProfileTests.test_each_missing_historical_commit_is_rejected': '3ded0918eab6a85050a3e6a880cbbc8a090a81005ec8915b6191d5fd006bcb7b', 'ExactCheckoutProfileTests.test_each_missing_historical_blob_is_rejected': '76d73fb7df91fdb63576920b986b826a8229bb21b03bcfb42582414566be063a', 'ExactCheckoutProfileTests.test_each_changed_historical_blob_is_rejected': '36a5777a72bfd78b504ba2a02fc834d43fb972a5bfc7ec8ea6e3a2afa1cbd807', 'ExactCheckoutProfileTests.test_historical_raw_tree_parent_and_size_pins_are_required': '6b46a61e8be3d76df07b0561714dacdf060c9526f170e9a36e03718b3f54a0dc', 'ExactCheckoutProfileTests.test_each_historical_tree_path_mode_and_blob_are_checked': 'e16dbc448d71abb192c9d7ec8719071a8e3c340ac8e0ed6c52e3bbcaa1c4dd48', 'ExactCheckoutProfileTests.test_five_complete_prefix_commits_run_original_author_and_check': '38a783b367c935b1d881284aaa40826751a5c2eda0303ca5acc150713aed337c', 'ExactCheckoutProfileTests.test_missing_fifth_prefix_keeps_original_author_rejection': '992ee6a467c851d1435dd64d14f3d1ae94d3ded37b23fb69d1257ba4484645ed', 'ExactCheckoutProfileTests.test_exact_prefix_edges_and_raw_bytes_are_checked': '7d70d7be9ed68bd7f2d1a7618d29f7ceab8d6cd4de7a8c50882cf610b68bb33c', 'ExactCheckoutProfileTests.test_exact_shallow_set_preserves_original_order_and_rejects_extra_bytes': '511317be6527ff8b65e5d1690cfe4144ec4bf33cb2dd4a8d8f47f746cfbabc8d', 'ExactCheckoutProfileTests.test_factory_requires_same_core_old_core_branch_and_one_parent': '00548be6b5c787d3f45e9fb2e59cd6751c04fc7573a04d37a7f4a595265a3a12', 'ExactCheckoutProfileTests.test_normal_git_depth_five_then_three_historical_fetches_preserve_real_boundaries': '4677602abd4f9590b3f32b7cc4dd57d682b6465cf59a2e895fece6e9ca158f8e', 'ExactCheckoutProfileTests.test_metadata_source_alias_and_writable_rejections_keep_the_file': '9017790d4c4cfadcf26e08706cb2000a7f3b38e2429a76bd9e3158bfea553e6d', 'ExactCheckoutProfileTests.test_metadata_deadline_expires_before_opening_a_missing_input': '8d1dd2ed93850b1b678b83352c7f7801fa913a40cdac2a3dd677ab973ead408a', 'ExactCheckoutProfileTests.test_dangling_git_overlay_paths_are_explicitly_refused': '47eb4307264e030f437c415e5058ebe980466ea4873093a031c82919a4ab141f', 'MergeCheckoutProfileTests.test_actual_eight_raws_and_inert_head_merge_are_complete': '61e34ac91f6ba26c14c3c3e7ed113223e5a7ec34b241063ea2ef05cc118e1278', 'MergeCheckoutProfileTests.test_exact_six_shallow_boundaries': '81b9623c06389d892fdd60de1901f50eb9335a30862892ba8b2cb8850a52b2dd', 'MergeCheckoutProfileTests.test_legacy_five_prefix_remains_original': 'c50f42ccf46b6cad4c30f05218236da563e9b624168a1272f11cfdb3db410886', 'MergeCheckoutProfileTests.test_old_verifiers_history_reader_and_budgets_unchanged': 'ef9ca2f6845d8f3698cdf6b13b79293b8ccd88bb58beacec099f8be64568e927', 'MergeCheckoutProfileTests.test_reordered_merge_parents_rejected': '60b71e7e4b33ba7875dd1db366b861af007742d8a22e4804c894ade62dec6dcc', 'MergeCheckoutProfileTests.test_third_merge_parent_rejected': 'fd37a0732e8293b9229b5488fdfd28d12bdd5f95596e39fb43c33728b95c162d', 'MergeCheckoutProfileTests.test_different_second_merge_parent_rejected': 'f558c36ab4b50f7cfb8dca4e3a945558337cd0af738465d5d44fabd12c32ae4f', 'MergeCheckoutProfileTests.test_extra_seed_parent_rejected': 'f2a55ba211fe8d032fac92337c1f4446706bd65c6768671264a2054e569024a9', 'MergeCheckoutProfileTests.test_missing_and_extra_raw_commits_rejected': '528dfd500f6e433c6e65b84750984f772d95c59ba82d7801f86a4b6fd64af3c9', 'MergeCheckoutProfileTests.test_each_raw_commit_byte_drift_rejected': '0b64d3f5baf8fadacaa7e770190bd3cecb89ae5fff426d80f1a287b57483c5e7', 'MergeCheckoutProfileTests.test_legacy_prefix_cannot_be_merge_profile': '7bb26b9d646e018be38cf79d47078be661db74008e9b53d06ddb53c42e9553da', 'MergeCheckoutProfileTests.test_unknown_profile_refused': 'f6721efd881e849c93458eaafeaedfb429e4e15cce8da51cd3c728d772dd252b', 'MergeCheckoutProfileTests.test_prefix_and_parent_identity_collision_rejected': '45e709407ddc4863b9651aa23757d707b62fa12b75a90d4267bbc4d78a6da7a5', 'MergeCheckoutProfileTests.test_shallow_missing_duplicate_extra_or_wrong_boundary_rejected': '9800f2d4ac30925d219d18f83044bc076f93dfbd33a5a1aa5ea19caa93afa99c', 'MergeCheckoutProfileTests.test_shallow_terminator_and_shape_rejected': '2f1674aff332bf5a9262f70f4daadab577040b98edb39566e93dc78309662ae9', 'CurrentCheckoutBindingsTests.test_current_workflow_has_complete_b5ef_and_full_history_inverses': '942c57a28b8df1dc6e667a437c61f8fa67f3019ccf6614b0dd8d61462118e6e3', 'CurrentCheckoutBindingsTests.test_rehashed_workflow_cannot_change_stage_branch_core_or_original_body': '94b346f981c9020b998ac26a64c167834ebec055270a3145d72231011ad7759c', 'CurrentCheckoutBindingsTests.test_current_factory_requires_exact_core_branch_and_parent_equality': '06f22e2d774b9f4108a6217c667d75055d5dfa17caf4823f5f69cc7626eeccce', 'CurrentCheckoutBindingsTests.test_retained_git_source_reader_requires_exact_row_bytes_and_zero_return': '33f42ff507c157497fd6f270ee431038e803fd61ee8eb9264d3673aee10fa65e', 'CurrentCheckoutBindingsTests.test_unlisted_retained_input_is_refused_before_any_git_call': '41b802346216893e87845761a9fe45f8b5c4b35634fc790b04133442f2bff458', 'CurrentCheckoutBindingsTests.test_legacy_configuration_stays_distinct_from_current_merge': 'a60446f92f6ae00f59de99b020cf9d600d4d06b7fb0a47a3a31b0681bb5a3bf0'}
ANCESTRY_DYNAMIC_AST=['8a03dd9e8c48d8d70060bc9a72cbf3661326faad4f247e0aa96cb4908c70f5e5', 'fcccb03fdf7018e0548b95b327cfce69a9aac245098baa2a981876a7795d9185', '431949135990627204c917cabdd3c3f6525348e630d4c7e8814002d097efeed5']
WORKFLOW_SPANS=[{'after': {'bytes': 9040, 'git_blob': '3243105ed2e1f446651c6c2930dbc2d3849f8909', 'sha256': 'b81b49e41dca6d8ca3b1fd0ed7441e918a6249cd4a49ea4abefb836cc8a0f2fd'}, 'before': {'bytes': 8989, 'git_blob': '4e43ac2025e4534d9fc162f15b00c1780fe64c0e', 'sha256': 'ea6bdb5ece7aba812ad6337fa695137cfc3067d5de7d3cb71bc1296d6567a5c1'}, 'label': 'add explicit independent successor branch', 'new_utf8': "    branches: ['integration/hia-runtime-core648-source-pair-a79e-r1', 'integration/hia-runtime-unified-core-source-pair-a79e-r1', 'codex/hia-runtime-frozen-main-pair-a79e-r1', 'codex/hia-runtime-core-main-d5d9-a79e-r1', 'codex/hia-runtime-exact-checkout-core43-a79e-r1', 'codex/hia-runtime-main0445-scheduler-a79e-r1', 'codex/hia-runtime9e435-repair-same-core-a79e-r1']", 'old_utf8': "    branches: ['integration/hia-runtime-core648-source-pair-a79e-r1', 'integration/hia-runtime-unified-core-source-pair-a79e-r1', 'codex/hia-runtime-frozen-main-pair-a79e-r1', 'codex/hia-runtime-core-main-d5d9-a79e-r1', 'codex/hia-runtime-exact-checkout-core43-a79e-r1', 'codex/hia-runtime-main0445-scheduler-a79e-r1']"}, {'after': {'bytes': 9040, 'git_blob': 'b7919ea1744943cd1edab7fbd5c759e30afd5288', 'sha256': 'f09a3d83a8a04bb280e2d81683aeed2d01ec1f6de125b3e3428ba272ae07d3c1'}, 'before': {'bytes': 9040, 'git_blob': '3243105ed2e1f446651c6c2930dbc2d3849f8909', 'sha256': 'b81b49e41dca6d8ca3b1fd0ed7441e918a6249cd4a49ea4abefb836cc8a0f2fd'}, 'label': 'exact eight-level successor prefix', 'new_utf8': '          fetch-depth: 8\n', 'old_utf8': '          fetch-depth: 5\n'}, {'after': {'bytes': 9060, 'git_blob': '5d0bda5f7aab33197c04f594fe4851195b584c07', 'sha256': 'f843426669be542e5a0dfccf586eed7f014be113e47f2a302902b4fca2d10b82'}, 'before': {'bytes': 9040, 'git_blob': 'b7919ea1744943cd1edab7fbd5c759e30afd5288', 'sha256': 'f09a3d83a8a04bb280e2d81683aeed2d01ec1f6de125b3e3428ba272ae07d3c1'}, 'label': 'select same-Core author explicitly', 'new_utf8': '            --output-parent "$RUNNER_TEMP/hia-cloud-pair" --expected-runtime "$EXPECTED_RUNTIME" --refresh-same-core \\\n', 'old_utf8': '            --output-parent "$RUNNER_TEMP/hia-cloud-pair" --expected-runtime "$EXPECTED_RUNTIME" \\\n'}, {'after': {'bytes': 9080, 'git_blob': '4eb0e15956144536ec074a65430959347e21344b', 'sha256': '04ba5b2056d5170b7d2470e1f2445dc4e538a2da4d3551f67a8781a9795e8bc1'}, 'before': {'bytes': 9060, 'git_blob': '5d0bda5f7aab33197c04f594fe4851195b584c07', 'sha256': 'f843426669be542e5a0dfccf586eed7f014be113e47f2a302902b4fca2d10b82'}, 'label': 'select exact additional admission profile', 'new_utf8': '            --expected-runtime "$EXPECTED_RUNTIME" --refresh-same-core \\\n            2>&1 | tee "$RUNNER_TEMP/hia-cloud-pair/additional-source-controls.log"', 'old_utf8': '            --expected-runtime "$EXPECTED_RUNTIME" \\\n            2>&1 | tee "$RUNNER_TEMP/hia-cloud-pair/additional-source-controls.log"'}, {'after': {'bytes': 9360, 'git_blob': '06849ff86c1f6b562700bced925c7f0ac3e3eac3', 'sha256': '54026c753006b80f2b22f7995c84889b6575dcf5c3c5946fa9476b71dbe443f6'}, 'before': {'bytes': 9080, 'git_blob': '4eb0e15956144536ec074a65430959347e21344b', 'sha256': '04ba5b2056d5170b7d2470e1f2445dc4e538a2da4d3551f67a8781a9795e8bc1'}, 'label': 'independent finite same-Core metadata controls', 'new_utf8': '      - name: Check exact same-Core source, history and repair routing\n        run: |\n          set -euo pipefail\n          python -I -B runtime/.github/scripts/test_hia_same_core_refresh.py -v \\\n            2>&1 | tee "$RUNNER_TEMP/hia-cloud-pair/same-core-refresh-controls.log"\n      - name: Run explicit public generators with original lifecycle owner\n', 'old_utf8': '      - name: Run explicit public generators with original lifecycle owner\n'}, {'purpose': 'Append only the new exact generation branch; retain the seven original entries', 'before': {'bytes': 9360, 'sha256': '54026c753006b80f2b22f7995c84889b6575dcf5c3c5946fa9476b71dbe443f6', 'git_blob': '06849ff86c1f6b562700bced925c7f0ac3e3eac3'}, 'after': {'bytes': 9411, 'sha256': 'c37f984ffa2c41fff11da1b7228eae8f06dd40c8cdb37feb1335d4a30c049046', 'git_blob': '51fe70c0cfbd8a2fd204ce472498f50fc85c517e'}, 'old_utf8': "    branches: ['integration/hia-runtime-core648-source-pair-a79e-r1', 'integration/hia-runtime-unified-core-source-pair-a79e-r1', 'codex/hia-runtime-frozen-main-pair-a79e-r1', 'codex/hia-runtime-core-main-d5d9-a79e-r1', 'codex/hia-runtime-exact-checkout-core43-a79e-r1', 'codex/hia-runtime-main0445-scheduler-a79e-r1', 'codex/hia-runtime9e435-repair-same-core-a79e-r1']", 'new_utf8': "    branches: ['integration/hia-runtime-core648-source-pair-a79e-r1', 'integration/hia-runtime-unified-core-source-pair-a79e-r1', 'codex/hia-runtime-frozen-main-pair-a79e-r1', 'codex/hia-runtime-core-main-d5d9-a79e-r1', 'codex/hia-runtime-exact-checkout-core43-a79e-r1', 'codex/hia-runtime-main0445-scheduler-a79e-r1', 'codex/hia-runtime9e435-repair-same-core-a79e-r1', 'codex/hia-runtime9e435-repair-same-core-a79e-r2']"}]
ORIGINAL_WORKFLOW_PIN={'bytes': 8989, 'git_blob': '4e43ac2025e4534d9fc162f15b00c1780fe64c0e', 'sha256': 'ea6bdb5ece7aba812ad6337fa695137cfc3067d5de7d3cb71bc1296d6567a5c1'}
REPAIR_LEAF_PINS={'scripts/rea_compatibility_ledger.py': {'bytes': 42194, 'git_blob': '48c261c516553ac2468fcf235e1ed1b85f7a71a7', 'sha256': '98d608deef9c19e41923b0450f70abf839153293ef3058c227f68c9b407b6ce8'}, 'tests/rea_compatibility_ledger_tests.py': {'bytes': 40690, 'git_blob': '8d792feb655ba14237943ac4cce11f574d4a52e9', 'sha256': 'd4f6fd57700985bd0382361a7e6a864347509e812d64f4971cb0cc86cef4ea6f'}, 'docs/rea-native/compatibility/REA_6_8_0_LEDGER.json': {'bytes': 792076, 'git_blob': '7305feeee78f332123771725f8596bb48bbdc95c', 'sha256': 'a62e4af650916f7b2ca3a8bdb63f97fa954f86b97fcf60f9f27bf035cd216da4'}, 'docs/qualification/rea-original-discovery-20261225/LEDGER.json': {'bytes': 776023, 'git_blob': 'dbb75044901f8d3ca6e533e3cd702e01e73e0b92', 'sha256': 'f559f2e858ae587a78ed640f6d4699ca6e02f83513fd5a253ab4f0c1ceddddee'}, 'tests/test_operator_client_contract.py': {'bytes': 30307, 'sha256': '3de315bfbf34252f19cdc8283ced68d48d4bd2d4728fac78530186e59332b1cc', 'git_blob': '1a0eaf5f95a748d71511ccf361daa4458037b039'}}
ORIGINAL_REFRESH_AST='c88e3886edd85148d80e494a6bd11433363f68faaf91f04825c367faf5bb64d5'

def node_hash(node):
    # Retained fingerprints include empty lists, as in Python 3.12.
    options={"show_empty":True} if sys.version_info >= (3,13) else {}
    return hashlib.sha256(ast.dump(node,include_attributes=False,**options).encode()).hexdigest()
def workflow_inverse(raw):
    text=raw.decode('utf-8')
    for span in reversed(WORKFLOW_SPANS):
        if checkout.pin(text.encode())!=span['after'] or text.count(span['new_utf8'])!=1:
            raise RuntimeError('exact workflow successor span differs')
        text=text.replace(span['new_utf8'],span['old_utf8'],1)
        if checkout.pin(text.encode())!=span['before']:
            raise RuntimeError('exact workflow predecessor span differs')
    if checkout.pin(text.encode())!=ORIGINAL_WORKFLOW_PIN:
        raise RuntimeError('complete retained 9e workflow differs')
    return text.encode()

class SameCoreRefreshMetadataTests(unittest.TestCase):
    def test_01_complete_workflow_inverse_retains_original_provider_and_consumers(self):
        raw=(ROOT/'.github/workflows/hia-cloud-source-pair.yml').read_bytes()
        self.assertEqual(checkout.pin(raw),checkout.CONFIG['workflow_pin'])
        old=workflow_inverse(raw)
        self.assertIn(b'fetch-depth: 5',old);self.assertIn(b'fetch-depth: 8',raw)
        self.assertEqual(raw.split(b'  source-pair-identity:',1)[1],old.split(b'  source-pair-identity:',1)[1])
        for change in (raw+b'\n',raw.replace(b'timeout-minutes: 15',b'timeout-minutes: 16'),
                       raw.replace(b'persist-credentials: false',b'persist-credentials: true'),
                       raw.replace(b'--refresh-same-core',b'')):
            with self.subTest(sha256=hashlib.sha256(change).hexdigest()),self.assertRaises(RuntimeError):workflow_inverse(change)
    def test_02_actual_source_parent_core_and_branch_constants_are_exact(self):
        raw=(HERE/'hia_cloud_source_pair.py').read_bytes();values=checkout.factory_constants(raw)
        self.assertEqual(values['BASE'],checkout.REFRESH_GRAPH['source_parent'])
        self.assertEqual(values['BASE'],values['SEED_PARENT'])
        self.assertEqual(values['CORE'],'2135f4db66a556ada97772935cb3075f4bfb8227')
        for key in ('CORE','CORE_TREE','OLD_CORE','BRANCH'):
            for literal in (repr(values[key]),json.dumps(values[key])):
                if literal.encode() in raw:
                    changed=raw.replace(literal.encode(),repr('foreign-'+values[key]).encode())
                    with self.subTest(key=key),self.assertRaises(RuntimeError):checkout.factory_constants(changed)
                    break
    def test_03_repair_controls_are_two_complete_independent_domains(self):
        specs=factory.REFRESH_CONTROL_SPECS
        self.assertEqual([(r['label'],r['path'],r['count']) for r in specs],[
            ('rea-mapping-refresh-controls','tests/rea_compatibility_ledger_tests.py',43),
            ('operator-client-report-controls','tests/test_operator_client_contract.py',27)])
        self.assertEqual(sum(factory.CONTROL_COUNTS.values()),520)
        for spec in specs:
            self.assertEqual(len(spec['ids']),spec['count']);self.assertEqual(spec['ids'],sorted(set(spec['ids'])))
            self.assertEqual(spec['source'],{k:REPAIR_LEAF_PINS[spec['path']][k] for k in ('bytes','sha256','git_blob')})
    def test_04_only_two_ledger_paths_extend_current_output_admission(self):
        marker=object()
        with mock.patch.object(factory,'allowed',return_value=({'original-output'},marker)):
            names,sync=factory.allowed_refresh(ROOT)
        self.assertIs(sync,marker)
        self.assertEqual(names,{'original-output','docs/rea-native/compatibility/REA_6_8_0_LEDGER.json',
                               'docs/qualification/rea-original-discovery-20261225/LEDGER.json'})
    def test_05_original_factory_functions_and_two_slot_scheduler_are_unchanged(self):
        self._unchanged('hia_cloud_source_pair.py')
    def test_06_original_checkout_guards_remain_exact_under_retained_profiles(self):
        self._unchanged('hia_cloud_checkout.py')
    def test_07_original_additional_suites_and_publication_guards_are_unchanged(self):
        self._unchanged('hia_main_source_controls.py')
        self.assertEqual(gate.SOURCE_COUNTS,(20,30,2,4,9,19,29,6,14))
        self.assertEqual(gate.METADATA_COUNT,36);self.assertEqual(gate.OWNER_SECONDS,180);self.assertEqual(gate.CLEANUP_SECONDS,3)
    def _unchanged(self,name):
        actual={n.name:node_hash(n) for n in ast.parse((HERE/name).read_bytes()).body if isinstance(n,ast.FunctionDef)}
        self.assertEqual({k:actual[k] for k in RETAINED_FUNCTIONS[name]},RETAINED_FUNCTIONS[name])
    def test_08_all_original_twenty_one_environment_method_bodies_remain(self):
        tree=ast.parse((HERE/'test_hia_cloud_source_pair_env.py').read_bytes())
        actual={c.name+'.'+n.name:node_hash(n) for c in tree.body if isinstance(c,ast.ClassDef)
                for n in c.body if isinstance(n,ast.FunctionDef) and n.name.startswith('test_')}
        self.assertEqual(actual,ENV_METHODS)
    def test_09_all_original_fifty_ancestry_methods_retain_their_assertions(self):
        tree=ast.parse((HERE/'test_hia_cloud_source_pair_ancestry.py').read_bytes())
        replacements={
            'test_current_workflow_has_complete_b5ef_and_full_history_inverses':'.github/workflows/hia-cloud-source-pair.yml',
            'test_rehashed_workflow_cannot_change_stage_branch_core_or_original_body':'.github/workflows/hia-cloud-source-pair.yml',
            'test_current_factory_requires_exact_core_branch_and_parent_equality':'.github/scripts/hia_cloud_source_pair.py'}
        actual={}
        for c in tree.body:
            if not isinstance(c,ast.ClassDef):continue
            for n in c.body:
                if not isinstance(n,ast.FunctionDef) or not n.name.startswith('test_'):continue
                if n.name in replacements:
                    self.assertEqual(ast.unparse(n.body[0].value),'retained_9e_source('+repr(replacements[n.name])+')')
                    n.body[0]=ast.parse('raw = (ROOT / '+repr(replacements[n.name])+').read_bytes()').body[0]
                actual[c.name+'.'+n.name]=node_hash(n)
        self.assertEqual(actual,ANCESTRY_METHODS)
        dynamic=[n for n in tree.body if (isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='mutations' for t in n.targets)) or (isinstance(n,ast.FunctionDef) and n.name=='refusal') or (isinstance(n,ast.For) and 'setattr(MergeCheckoutProfileTests' in ast.unparse(n))]
        self.assertEqual([node_hash(n) for n in dynamic],ANCESTRY_DYNAMIC_AST)
        self.assertEqual(len(actual)+len(next(n.value.keys for n in dynamic if isinstance(n,ast.Assign))),50)
    def test_10_refresh_configuration_rejects_unknown_or_changed_domains(self):
        checkout.verify_refresh_configuration()
        changes=[lambda c:c.update(unknown=True),lambda c:c['factory'].update(CORE='0'*40),
                 lambda c:c['historical_order'].reverse(),lambda c:c['files'].pop(),
                 lambda c:c['prefix_order'].reverse(),lambda c:c['refresh_graph'].update(fetch_depth=9),
                 lambda c:c['fixed_commits'].pop(next(iter(c['fixed_commits']))),
                 lambda c:c['capsule_pin'].update(bytes=c['capsule_pin']['bytes']+1)]
        for index,change in enumerate(changes):
            c=copy.deepcopy(checkout.CONFIG);change(c)
            with self.subTest(index=index),mock.patch.object(checkout,'CONFIG',c),self.assertRaises(RuntimeError):checkout.verify_refresh_configuration()
    def _rows(self):
        order,graph=checkout.verify_refresh_configuration();head='1'*40;base=graph['source_parent']
        edges={head:[base],base:[graph['source']],graph['source']:[graph['retained_seed']],
               graph['retained_seed']:[graph['retained_merge']],graph['retained_merge']:[checkout.MERGE_CONFIG['prefix_order'][0],checkout.MERGE_CONFIG['merge_graph']['extra_parent']],
               **checkout.MERGE_CONFIG['merge_graph']['parents']}
        rows=[]
        for oid in [head,base,*order]:
            tree=graph['source_parent_tree'] if oid==base else graph['source_tree'] if oid==graph['source'] else checkout.CONFIG['fixed_commits'].get(oid,{}).get('tree','2'*40)
            rows.append({'oid':oid,'tree':tree,'parents':edges[oid]})
        return rows,head,base
    def test_11_metadata_graph_has_thirteen_nodes_and_preserves_both_original_ancestors(self):
        # These are declared edge records, not invented raw Git commits or qualification receipts.
        rows,head,base=self._rows();self.assertEqual(checkout.verify_refresh_rows(rows,head,base),rows)
        self.assertEqual(len(rows),13)
    def test_12_missing_extra_or_reordered_parent_edges_are_refused(self):
        rows,head,base=self._rows()
        bad=[rows[:-1],rows+[copy.deepcopy(rows[-1])],list(reversed(rows))]
        for index in (0,1,2,4):
            changed=copy.deepcopy(rows);changed[index]['parents']=['3'*40];bad.append(changed)
        changed=copy.deepcopy(rows);changed[4]['parents'].reverse();bad.append(changed)
        for row in bad:
            with self.subTest(shape=str(row[:2])),self.assertRaises(RuntimeError):checkout.verify_refresh_rows(row,head,base)
    def test_13_actual_source_and_repair_tree_values_cannot_be_substituted(self):
        rows,head,base=self._rows()
        for index in (1,2):
            changed=copy.deepcopy(rows);changed[index]['tree']='0'*40
            with self.subTest(index=index),self.assertRaises(RuntimeError):checkout.verify_refresh_rows(changed,head,base)
        with self.assertRaises(RuntimeError):checkout.verify_refresh_rows(rows,head,'4'*40)
    def test_14_the_six_actual_shallow_boundaries_stay_closed(self):
        names=checkout.MERGE_CONFIG['merge_graph']['shallow_prefix']+checkout.CONFIG['historical_order']
        raw=('\n'.join(names)+'\n').encode();self.assertEqual(checkout.selected_shallow(raw),names)
        for changed in (raw[:-1],raw+names[0].encode()+b'\n',raw.replace(names[0].encode(),b'0'*40),raw.replace(names[0].encode()+b'\n',b'')):
            with self.subTest(raw=changed),self.assertRaises(RuntimeError):checkout.selected_shallow(changed)
    def test_15_real_retained_seed_and_merge_raw_bytes_match_their_complete_pins(self):
        capsule=json.loads((ROOT/'config/hia-product-ancestry.json').read_bytes())
        raws={r['oid']:base64.b64decode(r['raw_commit_base64'],validate=True) for r in capsule['commits']}
        for oid,expected in checkout.REFRESH_RETAINED_COMMITS.items():
            self.assertEqual(checkout.parse_commit(raws[oid],oid,expected),expected)
            with self.assertRaises(RuntimeError):checkout.parse_commit(raws[oid]+b'\n',oid,expected)
    def test_16_incomplete_raw_prefix_fails_before_any_partial_admission(self):
        _,graph=checkout.verify_refresh_configuration()
        for raws in ({},{graph['source']:b'not a commit'}):
            with self.subTest(keys=list(raws)),self.assertRaises(RuntimeError):checkout.verify_refresh_prefix(raws,'1'*40,graph['source_parent'])
    def test_17_missing_explicit_mode_cannot_start_an_outer_or_child(self):
        argv=['factory','--runtime','/foreign','--core','/foreign','--output-parent','/foreign']
        with mock.patch.object(sys,'argv',argv),mock.patch.object(factory,'outer') as old,mock.patch.object(factory,'outer_refresh_same_core') as new:
            with self.assertRaisesRegex(RuntimeError,'explicit same-Core'):factory.main()
            old.assert_not_called();new.assert_not_called()
    def test_18_explicit_mode_selects_same_core_children_and_original_source_controls(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)
            base=['factory','--runtime',str(root),'--core',str(root),'--output-parent',str(root),'--refresh-same-core']
            with mock.patch.object(sys,'argv',base),mock.patch.object(factory,'outer') as old,mock.patch.object(factory,'outer_refresh_same_core',return_value=0) as new:
                self.assertEqual(factory.main(),0);new.assert_called_once();old.assert_not_called()
            for action,function in [('generate','child_refresh_same_core'),('controls','child_controls_refresh'),('source-controls','child_source_controls')]:
                with self.subTest(action=action),mock.patch.object(sys,'argv',base+['--child',action,'--deadline-ns','12000000000']),mock.patch.object(factory,function) as selected:
                    self.assertEqual(factory.main(),0);selected.assert_called_once_with(root,root,root,12.0)
    def _repair_controls(self,mutation=None):
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary);root=base/'root';out=base/'out';root.mkdir();out.mkdir();calls=[]
            for spec in factory.REFRESH_CONTROL_SPECS:
                p=root/spec['path'];p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((ROOT/spec['path']).read_bytes())
            def original(*args):calls.append(('original',args[-1]))
            def command(argv,cwd,output,label,deadline,cap):
                calls.append((label,deadline,cap));spec=next(s for s in factory.REFRESH_CONTROL_SPECS if s['label']==label)
                text='\n'.join(x.rsplit('.',1)[1]+' ('+x+') ... ok' for x in spec['ids'])+'\n\nRan '+str(spec['count'])+' tests in 0.0s\n\nOK\n'
                if mutation is not None:text=mutation(text,spec)
                path=out/'commands'/label;path.mkdir(parents=True);(path/'stderr').write_text(text);return b''
            with mock.patch.object(factory,'child_controls',side_effect=original),mock.patch.object(factory,'run_command',side_effect=command):factory.child_controls_refresh(root,root,out,12.0)
            report=json.loads((out/'commands/same-core-repair-control-domain.json').read_bytes())
            return calls,report
    def test_19_repair_controls_keep_original_first_and_one_absolute_deadline(self):
        calls,report=self._repair_controls()
        self.assertEqual(calls,[('original',12.0),('rea-mapping-refresh-controls',12.0,180),('operator-client-report-controls',12.0,180)])
        self.assertEqual(report['additional_count'],70);self.assertEqual(report['original_outer_count'],520)
        self.assertEqual(report['original_nested_count'],16);self.assertFalse(report['original_source_controls_replaced'])
    def test_20_repair_control_missing_duplicate_wrong_count_and_skip_are_refused(self):
        mutations=[lambda t,s:t.replace('Ran '+str(s['count'])+' tests','Ran 1 tests'),
                   lambda t,s:t.split('\n',1)[1],lambda t,s:t.split('\n',1)[0]+'\n'+t,
                   lambda t,s:t.replace('\nOK\n','\nOK (skipped=1)\n')]
        for index,mutation in enumerate(mutations):
            with self.subTest(index=index),self.assertRaises(RuntimeError):self._repair_controls(mutation)
    def test_21_same_core_refresh_retains_every_original_author_statement(self):
        tree=ast.parse((HERE/'hia_cloud_source_pair.py').read_bytes());node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='child_refresh_same_core')
        new=[];removed=0
        for statement in node.body:
            if isinstance(statement,ast.For) and isinstance(statement.target,ast.Tuple) and [ast.unparse(x) for x in statement.target.elts]==['label','extra']:
                removed+=1
                inner=statement.body[0];self.assertEqual(ast.literal_eval(inner.iter),('refresh-mapping','check-mapping'))
                self.assertEqual(len(ast.literal_eval(statement.iter)),2)
                continue
            new.append(statement)
        self.assertEqual(removed,1);node.body=new
        self.assertEqual(ast.unparse(node.body[0].value),'allowed_refresh(root)');node.body[0].value.func.id='allowed'
        self.assertEqual(node_hash(node),ORIGINAL_REFRESH_AST)

class SameCoreRefreshActualSourceTests(unittest.TestCase):
    def test_actual_checkout_receipt_contains_all_thirteen_original_commit_bodies(self):
        p=Path(os.environ['RUNNER_TEMP'])/'hia-cloud-pair/checkout-profile.json';r=json.loads(p.read_bytes())
        self.assertEqual(r['profile'],checkout.REFRESH_PROFILE);self.assertEqual(r['status'],'PASS_METADATA_OBJECT_INPUTS')
        self.assertEqual(r['head'],os.environ['GITHUB_SHA']);self.assertEqual(r['source_parent'],factory.BASE)
        all_raw={x['oid']:base64.b64decode(x['base64'],validate=True) for x in r['raw_commits']}
        selected={oid:all_raw[oid] for oid in [r['head'],factory.BASE,*checkout.CONFIG['prefix_order']]}
        self.assertEqual(checkout.selected_prefix(selected,r['head'],factory.BASE),r['prefix_commits'])
        self.assertEqual(len(r['raw_commits']),16);self.assertEqual(len(r['historical_files']),5)
        self.assertFalse(r['source_generation_passed']);self.assertFalse(r['refs_written'])
    def test_actual_current_production_inputs_keep_one_core_without_reprojection(self):
        names=set(factory.JSON_PINS)|set(factory.LITERALS)|{factory.ARM_EXPORTER,factory.ARM_QUALIFICATION,factory.REGISTRY_INPUTS,factory.REGISTRY_AUTHOR}
        for path in sorted(names):
            raw=(ROOT/path).read_bytes();self.assertEqual(raw,factory.git(ROOT,'show',factory.BASE+':'+path))
            self.assertEqual(raw,factory.git(ROOT,'show',factory.SAME_CORE_SOURCE+':'+path))
        pair=json.loads((ROOT/factory.PAIR).read_bytes());release=json.loads((ROOT/factory.RELEASE).read_bytes());formal=json.loads((ROOT/factory.FORMAL).read_bytes())
        self.assertEqual(pair['hepta_source_sha'],factory.CORE);self.assertEqual({k:release['core'][k] for k in ('commit','tree')},{'commit':factory.CORE,'tree':factory.CORE_TREE})
        self.assertEqual(formal['core_commit'],factory.CORE)
        self.assertFalse(pair['production_activated']);self.assertFalse(formal['receipt_authorizes_execution'])
    def test_actual_five_repairs_match_the_reviewed_source_parent(self):
        self.assertEqual(factory.git(ROOT,'rev-parse',factory.BASE+'^{tree}').decode().strip(),factory.SAME_CORE_PARENT_TREE)
        for path,expected in REPAIR_LEAF_PINS.items():
            raw=(ROOT/path).read_bytes();self.assertEqual(checkout.pin(raw),{k:expected[k] for k in ('bytes','sha256','git_blob')})
            self.assertEqual(raw,factory.git(ROOT,'show',factory.BASE+':'+path))
    def test_actual_retained_merge_is_an_ancestor_not_the_new_source_parent_shape(self):
        r={'generation_mode':factory.SAME_CORE_MODE,'same_core_source':factory.SAME_CORE_SOURCE}
        result=gate.admit_refresh_parent(factory,ROOT,r)
        self.assertFalse(result['current_source_parent_is_merge']);self.assertEqual(result['source_parent'],factory.BASE)
        self.assertEqual(result['retained_merge_parents'],[gate.BASE,gate.EXTRA])
        for changed in ({},dict(r,same_core_source='0'*40),dict(r,generation_mode='foreign')):
            with self.subTest(report=changed),self.assertRaises(ValueError):gate.admit_refresh_parent(factory,ROOT,changed)

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    if suite.countTestCases()!=25:raise SystemExit('complete same-Core 25-case domain required')
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() and result.testsRun==25 and not result.skipped else 1)
