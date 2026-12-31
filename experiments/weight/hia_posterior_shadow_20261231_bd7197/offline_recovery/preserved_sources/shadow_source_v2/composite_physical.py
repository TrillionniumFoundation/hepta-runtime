# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact-byte admission of three preserved failures plus the completed v4 audit.

Metadata only: no episode JSON, NumPy, model, head, RNG, or native execution.
"""
import math
from pathlib import Path
from original import shadow_contract as O
import composite_common as P

ARCHIVE_ROLES = {'audit_actual': 'actual/ACTUAL_EXECUTION.json',
 'audit_artifact_manifest': 'actual/ARTIFACT_MANIFEST.json',
 'audit_outer_intent': 'actual/OUTER_INTENT.json',
 'audit_q_certificate': 'actual/G4_Q_CERTIFICATE.json',
 'audit_run_intent': 'actual/RUN_INTENT.json',
 'audit_source_freeze': 'metadata/AUDIT_FREEZE.json',
 'audit_source_review': 'metadata/INDEPENDENT_SOURCE_REVIEW.json',
 'audit_stage_intent': 'actual/NUMERIC_INTENT.json',
 'audit_stage_result': 'actual/NUMERIC_STAGE_RESULT.json',
 'candidate_independent_review': 'bound_inputs/original_restored/inputs/evidence/INDEPENDENT_RECOVERY_REVIEW.json',
 'checker_stage_intent': 'bound_inputs/continuation_v2/actual_once/CHECKER_INTENT.json',
 'checker_stage_result': 'bound_inputs/continuation_v2/actual_once/CHECKER_STAGE_RESULT.json',
 'cold_stage_intent': 'bound_inputs/continuation_v2/actual_once/COLD_INTENT.json',
 'cold_stage_result': 'bound_inputs/continuation_v2/actual_once/COLD_STAGE_RESULT.json',
 'continuation_actual': 'bound_inputs/continuation_v2/actual_once/ACTUAL_EXECUTION.json',
 'continuation_artifact': 'bound_inputs/continuation_v2/CONTINUATION_V2_FULL_EVIDENCE.zip',
 'continuation_outer_intent': 'bound_inputs/continuation_v2/actual_once/OUTER_INTENT.json',
 'continuation_owner_terminal': 'bound_inputs/continuation_v2/actual_once/OWNER_TERMINAL.json',
 'continuation_run_intent': 'bound_inputs/continuation_v2/actual_once/RUN_INTENT.json',
 'continuation_source_freeze': 'bound_inputs/continuation_v2/CONTINUATION_FREEZE.json',
 'continuation_source_review': 'bound_inputs/continuation_v2/INDEPENDENT_SOURCE_REVIEW.json',
 'continuation_transport_result': 'bound_inputs/continuation_v2/EXTERNAL_TERMINAL_OBSERVATION.json',
 'cumulative_counters': 'actual/CUMULATIVE_COUNTS.json',
 'dyadic_review': 'bound_inputs/independent_hia_review/EXACT_DYADIC_READOUT_INDEPENDENT_REVIEW.json',
 'ewma_fields': 'bound_inputs/original_restored/inputs/fields/EWMA_FIELDS.npz',
 'ewma_qualification': 'bound_inputs/original_restored/inputs/evidence/EWMA_QUALIFICATION.json',
 'fresh_admission': 'bound_inputs/original_restored/inputs/ADMISSION.json',
 'fresh_check': 'actual/NUMERIC_COMPLETION.json',
 'fresh_episodes': 'bound_inputs/continuation_v2/actual_once/unique_panel/EPISODES.jsonl.gz',
 'fresh_predeclared_protocol': 'bound_inputs/original_restored/source/tools/hcsn/posterior_nonnegative_validation_20261231_bd7197/PREDECLARED_PROTOCOL_ZH.md',
 'fresh_protocol': 'bound_inputs/original_restored/source/tools/hcsn/posterior_nonnegative_validation_20261231_bd7197/PROTOCOL_ZH.md',
 'fresh_results': 'bound_inputs/continuation_v2/actual_once/unique_panel/RESULTS.json',
 'fresh_source_freeze': 'bound_inputs/original_restored/source/tools/hcsn/posterior_nonnegative_validation_20261231_bd7197/SOURCE_FREEZE.json',
 'hcsn_fields': 'bound_inputs/original_restored/inputs/fields/HCSN_FIELDS.npz',
 'hcsn_qualification': 'bound_inputs/original_restored/inputs/evidence/HCSN_QUALIFICATION.json',
 'main_actual': 'bound_inputs/continuation_v2/actual_once/MAIN_ACTUAL.json',
 'main_stage_intent': 'bound_inputs/continuation_v2/actual_once/MAIN_INTENT.json',
 'main_stage_result': 'bound_inputs/continuation_v2/actual_once/MAIN_STAGE_RESULT.json',
 'old_fields': 'bound_inputs/original_restored/inputs/fields/POSTERIOR_FIELDS.npz',
 'original_cold_inputs': 'bound_inputs/original_restored/inputs/COLD_INPUTS.npy',
 'original_failed_execution': 'bound_inputs/original_restored/inputs/FROZEN_EXECUTION_IDENTITY.json',
 'original_failed_results': 'bound_inputs/original_restored/inputs/FROZEN_RESULTS.json',
 'original_failed_zip': 'bound_inputs/original_restored/original_failed/FRESH_POSITIVE_VALIDATION_V1.zip',
 'panel_cold_expected': 'bound_inputs/continuation_v2/actual_once/unique_panel/COLD_EXPECTED.json',
 'panel_cold_result': 'bound_inputs/continuation_v2/actual_once/unique_panel/COLD_RESULT.json',
 'prefix1472': 'bound_inputs/original_restored/inputs/PREFIX_1472.jsonl',
 'prefix_admission': 'bound_inputs/original_restored/inputs/PREFIX_ADMISSION.json',
 'prior_checker': 'bound_inputs/continuation_v2/actual_once/INDEPENDENT_CHECK.json',
 'recovery_inputs': 'bound_inputs/original_restored/original_metadata/RECOVERY_INPUTS.LOCAL.json',
 'suffix64': 'bound_inputs/continuation_v2/actual_once/SUFFIX_64.jsonl',
 'v2_failure_review': 'bound_inputs/independent_hia_review/V2_ACTUAL_FAILURE_INDEPENDENT_REVIEW.json',
 'v3_actual': 'bound_inputs/numeric_completion_v3/actual_once/ACTUAL_EXECUTION.json',
 'v3_artifact': 'bound_inputs/numeric_completion_v3/NUMERIC_COMPLETION_V3_FULL_EVIDENCE.zip',
 'v3_checkpoint': 'bound_inputs/numeric_completion_v3/actual_once/NUMERIC_COMPLETION.json',
 'v3_failure_review': 'bound_inputs/independent_hia_review/V3_ACTUAL_FAILURE_INDEPENDENT_REVIEW.json',
 'v3_outer_intent': 'bound_inputs/numeric_completion_v3/actual_once/OUTER_INTENT.json',
 'v3_owner_terminal': 'bound_inputs/numeric_completion_v3/actual_once/OWNER_TERMINAL.json',
 'v3_q_certificate': 'bound_inputs/numeric_completion_v3/actual_once/PREFIX_Q_CERTIFICATE.json',
 'v3_run_intent': 'bound_inputs/numeric_completion_v3/actual_once/RUN_INTENT.json',
 'v3_source_freeze': 'bound_inputs/numeric_completion_v3/NUMERIC_FREEZE.json',
 'v3_source_review': 'bound_inputs/numeric_completion_v3/INDEPENDENT_SOURCE_REVIEW.json',
 'v3_stage_intent': 'bound_inputs/numeric_completion_v3/actual_once/NUMERIC_INTENT.json',
 'v3_stage_result': 'bound_inputs/numeric_completion_v3/actual_once/NUMERIC_STAGE_RESULT.json',
 'v3_transport_result': 'bound_inputs/numeric_completion_v3/EXTERNAL_TERMINAL_OBSERVATION.json'}

ASSET_DESCRIPTORS = {'actual_numeric_review': {'bytes': 13927,
                           'path': '/tmp/wsp-bd7197-root-recovery/independent_hia_review/V4_ACTUAL_NUMERIC_INDEPENDENT_REVIEW.json',
                           'sha256': '20fc762f5d5d27e15840f1d1dbdb3cbc0a7a7b41354837370fa068bb01dfdfaf'},
 'audit_actual': {'bytes': 6426,
                  'path': '/tmp/wsp-bd7197-root-recovery/saved_numeric_audit_v4/actual_once/ACTUAL_EXECUTION.json',
                  'sha256': '95d1eadd779c5aedc52c2628a5f5d80583b14e10e0f149121067e97cf6aea923'},
 'audit_artifact': {'bytes': 19014002,
                    'path': '/tmp/wsp-bd7197-root-recovery/saved_numeric_audit_v4/SAVED_NUMERIC_AUDIT_V4_FULL_EVIDENCE.zip',
                    'sha256': '15d8981d000e3ca712d62606695b91a71c00016218106f329e518ca060e045fe'},
 'audit_artifact_manifest': {'bytes': 22475,
                             'path': '/tmp/wsp-bd7197-root-recovery/saved_numeric_audit_v4/actual_once/ARTIFACT_MANIFEST.json',
                             'sha256': '229cf2231e678d16511838d2c44fba3e4019d991bdbbc4b990876371ff572169'},
 'audit_dispatch_observation': {'bytes': 603,
                                'path': '/tmp/wsp-bd7197-root-recovery/saved_numeric_audit_v4/EXTERNAL_DISPATCH_OBSERVATION.json',
                                'sha256': 'fc1c0b5c46dd7d9fecd66e0cc97624cb5c6a388bc9747b8c064a14f23e087f31'},
 'audit_outer_intent': {'bytes': 1080,
                        'path': '/tmp/wsp-bd7197-root-recovery/saved_numeric_audit_v4/actual_once/OUTER_INTENT.json',
                        'sha256': '4c3afafa076d11323e543000f6dce31c1a780b2c6140302e79d1383d22184786'},
 'audit_owner_terminal': {'bytes': 560,
                          'path': '/tmp/wsp-bd7197-root-recovery/saved_numeric_audit_v4/actual_once/OWNER_TERMINAL.json',
                          'sha256': '37039d6587f5d428abd4f83aa78f2c60164505ee70aceae6c402e4561c2c38f6'},
 'audit_q_certificate': {'bytes': 6052,
                         'path': '/tmp/wsp-bd7197-root-recovery/saved_numeric_audit_v4/actual_once/G4_Q_CERTIFICATE.json',
                         'sha256': '01b24843256af7cf56d44d0850c6a7ebb162ffec1df5ddf43631c8ee2d6e70d6'},
 'audit_run_intent': {'bytes': 4116,
                      'path': '/tmp/wsp-bd7197-root-recovery/saved_numeric_audit_v4/actual_once/RUN_INTENT.json',
                      'sha256': '16d37a17baedc526bf7dfdf934e108eb69b3ce9fcdc5eba3e7927c99e332da07'},
 'audit_source_freeze': {'bytes': 35782,
                         'path': '/tmp/wsp-bd7197-root-recovery/saved_numeric_audit_v4/AUDIT_FREEZE.json',
                         'sha256': '2e0f52e69232c32d1f76e38114657cf18bac6aedb454791c0eee12586f10d51a'},
 'audit_source_review': {'bytes': 8671,
                         'path': '/tmp/wsp-bd7197-root-recovery/saved_numeric_audit_v4/INDEPENDENT_SOURCE_REVIEW.json',
                         'sha256': '59d0ca2f8cd231a1dc2757fad8b20e90022b585aa29bf53f090e7db7b336c984'},
 'audit_stage_intent': {'bytes': 663,
                        'path': '/tmp/wsp-bd7197-root-recovery/saved_numeric_audit_v4/actual_once/NUMERIC_INTENT.json',
                        'sha256': '7bfd765efd7906635ddc377e72c4e82a02d49ad037356d70b3c373d14343c4d9'},
 'audit_stage_result': {'bytes': 1046,
                        'path': '/tmp/wsp-bd7197-root-recovery/saved_numeric_audit_v4/actual_once/NUMERIC_STAGE_RESULT.json',
                        'sha256': 'b5fe30bc3b363d8ace9d999921294b0595bebc4c905a4267e921a9f85ee9b19d'},
 'audit_transport_result': {'bytes': 1275,
                            'path': '/tmp/wsp-bd7197-root-recovery/saved_numeric_audit_v4/EXTERNAL_TERMINAL_OBSERVATION.json',
                            'sha256': 'd1c8b2e6a770f3bc94266afb857d723bb93e4fa9bd8f280cb2d6c71d4d43ea69'},
 'candidate_independent_review': {'bytes': 6596,
                                  'path': '/tmp/wsp-bd7197-root-recovery/original_restored/inputs/evidence/INDEPENDENT_RECOVERY_REVIEW.json',
                                  'sha256': 'b69151163ae7531edb8fdf2f74efb8fb3dc9b0afad01fe81a290b4e54aa2d504'},
 'checker_stage_intent': {'bytes': 593,
                          'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/actual_once/CHECKER_INTENT.json',
                          'sha256': 'c7e79dedab455ee52fd21ed868fce715f0a3bb22033a01a602a6b6f50ed4569a'},
 'checker_stage_result': {'bytes': 1039,
                          'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/actual_once/CHECKER_STAGE_RESULT.json',
                          'sha256': '3fae19428c290c2368381687b33a4ddc6b1ee8f5c5a98e3807a9a22d355768b9'},
 'cold_stage_intent': {'bytes': 830,
                       'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/actual_once/COLD_INTENT.json',
                       'sha256': '5df33ff6c15dc50c463a93a7cfcef90a476b76a356216d1522621abc3e16d7a1'},
 'cold_stage_result': {'bytes': 1211,
                       'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/actual_once/COLD_STAGE_RESULT.json',
                       'sha256': '5773a1ec9bae5f31c1f14caacc8874b98c5c506257cb8b367c1da85a83d9c031'},
 'continuation_actual': {'bytes': 7346,
                         'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/actual_once/ACTUAL_EXECUTION.json',
                         'sha256': '0fc3dd4023b9b0519c4d1cd1e3fcd243aeaa28cb953f41dbd043b8809ce00434'},
 'continuation_artifact': {'bytes': 4618086,
                           'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/CONTINUATION_V2_FULL_EVIDENCE.zip',
                           'sha256': '305af6f7600e8d5a3c2ca5d9168de212e5a514daccd6ddb9fc184b19c01b7942'},
 'continuation_outer_intent': {'bytes': 1279,
                               'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/actual_once/OUTER_INTENT.json',
                               'sha256': '57707d864119a5e01d4b6e14e25219e512229a89e3aa6df5457da3277210d1f2'},
 'continuation_owner_terminal': {'bytes': 593,
                                 'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/actual_once/OWNER_TERMINAL.json',
                                 'sha256': '619c6c68371aab13b24751ac2a4efee5c69fcc5525a7a1eb49612016ea3d8a35'},
 'continuation_run_intent': {'bytes': 3099,
                             'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/actual_once/RUN_INTENT.json',
                             'sha256': 'a191c1324185f5be3d5df3d7c0ba5d89c6602e8833adcc3452b3f8994288c0d8'},
 'continuation_source_freeze': {'bytes': 15194,
                                'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/CONTINUATION_FREEZE.json',
                                'sha256': 'f10b772a21fa3dcabae41c7d4d2192d2896565bb9d5ad8f2caa9d80d6906f40d'},
 'continuation_source_review': {'bytes': 5830,
                                'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/INDEPENDENT_SOURCE_REVIEW.json',
                                'sha256': '4c719babda7e588373db3b637f651b641b2cb198fafaf2fead93c930091b5dcd'},
 'continuation_transport_result': {'bytes': 1020,
                                   'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/EXTERNAL_TERMINAL_OBSERVATION.json',
                                   'sha256': 'b10ca37d53a3c963b909e7d0b69743a594d37bb052e495c7c1beecfc32f4ca70'},
 'cumulative_counters': {'bytes': 2250,
                         'path': '/tmp/wsp-bd7197-root-recovery/saved_numeric_audit_v4/actual_once/CUMULATIVE_COUNTS.json',
                         'sha256': 'd17461871ec471a7fa47b6d50fcc74ce54a3980e087494a44826f94eb5d91f97'},
 'dyadic_review': {'bytes': 6454,
                   'path': '/tmp/wsp-bd7197-root-recovery/independent_hia_review/EXACT_DYADIC_READOUT_INDEPENDENT_REVIEW.json',
                   'sha256': '0fb59161fb3151a3828983fec4954eaaf117afa3c526875cf6467b0552349d84'},
 'ewma_fields': {'bytes': 1314,
                 'path': '/tmp/wsp-bd7197-root-recovery/original_restored/inputs/fields/EWMA_FIELDS.npz',
                 'sha256': '22be685859e7083ba52e1b1249a5eb13367a005aeeef067a2d070cab119d9261'},
 'ewma_qualification': {'bytes': 4945,
                        'path': '/tmp/wsp-bd7197-root-recovery/original_restored/inputs/evidence/EWMA_QUALIFICATION.json',
                        'sha256': 'ef997fcdeaf0c88562ef22b57c72023291049b0438084cf184eb3341c9cd95e6'},
 'fresh_admission': {'bytes': 3359,
                     'path': '/tmp/wsp-bd7197-root-recovery/original_restored/inputs/ADMISSION.json',
                     'sha256': '6d4206f747ea2537ce7978923bb42d2023605ebab42e12935866fa5b497b3425'},
 'fresh_check': {'bytes': 10854,
                 'path': '/tmp/wsp-bd7197-root-recovery/saved_numeric_audit_v4/actual_once/NUMERIC_COMPLETION.json',
                 'sha256': '830bd2c9c7210c2d7abe0fb28da179894a1d36ec50e983f10e16aede61e8a61f'},
 'fresh_episodes': {'bytes': 1366475,
                    'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/actual_once/unique_panel/EPISODES.jsonl.gz',
                    'sha256': '0066ad620e94aff521319cbc0094d19edf20bb35522255b1c88ff3ee4fb7dd44'},
 'fresh_predeclared_protocol': {'bytes': 15759,
                                'path': '/tmp/wsp-bd7197-root-recovery/original_restored/source/tools/hcsn/posterior_nonnegative_validation_20261231_bd7197/PREDECLARED_PROTOCOL_ZH.md',
                                'sha256': 'dd3cef65b4ae16aeb397dc4babc3ef97ba9abe2bf5bfb3ad0523dde2b9b63886'},
 'fresh_protocol': {'bytes': 9782,
                    'path': '/tmp/wsp-bd7197-root-recovery/original_restored/source/tools/hcsn/posterior_nonnegative_validation_20261231_bd7197/PROTOCOL_ZH.md',
                    'sha256': 'f7441e8631c5f774ec13dd8219af0ff285c639c3fb600b1a3ee187c8d6eacaa4'},
 'fresh_results': {'bytes': 634836,
                   'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/actual_once/unique_panel/RESULTS.json',
                   'sha256': '85124da93e9c8bfd39df765a8d5e6a2bc37c8f5afc273e5a060f5aa38b576b70'},
 'fresh_source_freeze': {'bytes': 7439,
                         'path': '/tmp/wsp-bd7197-root-recovery/original_restored/source/tools/hcsn/posterior_nonnegative_validation_20261231_bd7197/SOURCE_FREEZE.json',
                         'sha256': 'e96353ebd4d1bfd0827a2dd044996b892b168192393637ba0f8b74d5b9d4491a'},
 'hcsn_fields': {'bytes': 1314,
                 'path': '/tmp/wsp-bd7197-root-recovery/original_restored/inputs/fields/HCSN_FIELDS.npz',
                 'sha256': '2a688d9d69d057ec253fb463a53f78b13e4acbc901ac25621c754c309b2797ee'},
 'hcsn_qualification': {'bytes': 4855,
                        'path': '/tmp/wsp-bd7197-root-recovery/original_restored/inputs/evidence/HCSN_QUALIFICATION.json',
                        'sha256': '1dffabd57ef13895019ec3f790645689165c9f943f471781757e81cc1f2eec8e'},
 'main_actual': {'bytes': 10306,
                 'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/actual_once/MAIN_ACTUAL.json',
                 'sha256': 'c8080b41ad730407ee2e2623d666bec03d3ccd043505fb78d138e5a208f1e487'},
 'main_stage_intent': {'bytes': 646,
                       'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/actual_once/MAIN_INTENT.json',
                       'sha256': '79108b256619d029140dbaa4567f52cf28ba52abb3688b93ad8231f180ce29ce'},
 'main_stage_result': {'bytes': 1025,
                       'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/actual_once/MAIN_STAGE_RESULT.json',
                       'sha256': '977847e967168ff206d6bd4cc37c77d7c38f699786ae94be3761d50fbc2c9a9c'},
 'old_fields': {'bytes': 2606,
                'path': '/tmp/wsp-bd7197-root-recovery/original_restored/inputs/fields/POSTERIOR_FIELDS.npz',
                'sha256': 'b8b2231e129099fe51d1b8320aa10b37bef7b3b32fd7faf8a6a9b8973c9c5ade'},
 'original_cold_inputs': {'bytes': 16512,
                          'path': '/tmp/wsp-bd7197-root-recovery/original_restored/inputs/COLD_INPUTS.npy',
                          'sha256': 'f50648b28b260245044d800835bf8a5d75d3feb4d137328b9c4bb31d07061d08'},
 'original_failed_execution': {'bytes': 9990,
                               'path': '/tmp/wsp-bd7197-root-recovery/original_restored/inputs/FROZEN_EXECUTION_IDENTITY.json',
                               'sha256': '9f9d4c24d1fc0abd529e11ba181cd4fb0e95112984dc11b1a9b4aa131cd9143c'},
 'original_failed_results': {'bytes': 529598,
                             'path': '/tmp/wsp-bd7197-root-recovery/original_restored/inputs/FROZEN_RESULTS.json',
                             'sha256': '4dfafd63c89c12b0c77f18b4ffd8a6c4465f063770d49d616ff218863de079ba'},
 'original_failed_zip': {'bytes': 1574159,
                         'path': '/tmp/wsp-bd7197-root-recovery/original_restored/original_failed/FRESH_POSITIVE_VALIDATION_V1.zip',
                         'sha256': '1e0289ae3fcc37076d7d4f05619d53d0809fc1af777e9279f7aada00f9b806ba'},
 'panel_cold_expected': {'bytes': 2758,
                         'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/actual_once/unique_panel/COLD_EXPECTED.json',
                         'sha256': '77b88f9cd52db7f1ddd96312d2ea85adf5aff605a18c6d5f0429a91b1f2e0450'},
 'panel_cold_result': {'bytes': 10982,
                       'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/actual_once/unique_panel/COLD_RESULT.json',
                       'sha256': '2b1eff35434865b6c16a26617bcf28dc2a50c53f468c4e925b2f056f98d55a51'},
 'prefix1472': {'bytes': 6549448,
                'path': '/tmp/wsp-bd7197-root-recovery/original_restored/inputs/PREFIX_1472.jsonl',
                'sha256': 'a8295272853f7eb65e5e97c36f4485f9e4d6a09279ccd8c0321a2da7bcbc2cfd'},
 'prefix_admission': {'bytes': 4646,
                      'path': '/tmp/wsp-bd7197-root-recovery/original_restored/inputs/PREFIX_ADMISSION.json',
                      'sha256': '69705d22dfa5fbad699617ad430458062572db88c2f6812f7522ba19226fa322'},
 'prior_checker': {'bytes': 4445,
                   'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/actual_once/INDEPENDENT_CHECK.json',
                   'sha256': '0effc9da5d810e23facad90e8d1f02e9b27a30acd55b52eae69186c921401c10'},
 'recovery_inputs': {'bytes': 7988,
                     'path': '/tmp/wsp-bd7197-root-recovery/original_restored/original_metadata/RECOVERY_INPUTS.LOCAL.json',
                     'sha256': 'af46271564ba9d63397218ecb41ebc0eedd2b26defb082a1183e5c9046883c0d'},
 'suffix64': {'bytes': 286717,
              'path': '/tmp/wsp-bd7197-root-recovery/continuation_v2/actual_once/SUFFIX_64.jsonl',
              'sha256': '8a84d5b868e6d24ab275c983eb5741c20bef7ec4c126755c0cf4c7d91dc7bffe'},
 'v2_failure_review': {'bytes': 7088,
                       'path': '/tmp/wsp-bd7197-root-recovery/independent_hia_review/V2_ACTUAL_FAILURE_INDEPENDENT_REVIEW.json',
                       'sha256': 'c9035b652a7b0466568176ab858d81ddd77bf0f26cf5a07e9c7f5b30537d3987'},
 'v3_actual': {'bytes': 4482,
               'path': '/tmp/wsp-bd7197-root-recovery/numeric_completion_v3/actual_once/ACTUAL_EXECUTION.json',
               'sha256': '9a67797a8018bc3bd23998eafb1699ae9220c782bdd94202f9cb84e1ede14e19'},
 'v3_artifact': {'bytes': 9270269,
                 'path': '/tmp/wsp-bd7197-root-recovery/numeric_completion_v3/NUMERIC_COMPLETION_V3_FULL_EVIDENCE.zip',
                 'sha256': '6948a4935d770687b83e99bbe800116e477ece5803e2e662b99674c7bc3894b8'},
 'v3_checkpoint': {'bytes': 5363,
                   'path': '/tmp/wsp-bd7197-root-recovery/numeric_completion_v3/actual_once/NUMERIC_COMPLETION.json',
                   'sha256': '6fee6ab0ee45af3c6c96cfae6e92e48209dfa97c0db990c501c40ffd51ea1da1'},
 'v3_failure_review': {'bytes': 9632,
                       'path': '/tmp/wsp-bd7197-root-recovery/independent_hia_review/V3_ACTUAL_FAILURE_INDEPENDENT_REVIEW.json',
                       'sha256': '972bd8da99c8f09bf08adbe0b4220d162c2a5d59712ad76da3f8ceef0d9698ee'},
 'v3_outer_intent': {'bytes': 1076,
                     'path': '/tmp/wsp-bd7197-root-recovery/numeric_completion_v3/actual_once/OUTER_INTENT.json',
                     'sha256': '415054be7a073236cac02e72d370aeb776e0f2451b7107dabac94d251b7effcb'},
 'v3_owner_terminal': {'bytes': 549,
                       'path': '/tmp/wsp-bd7197-root-recovery/numeric_completion_v3/actual_once/OWNER_TERMINAL.json',
                       'sha256': 'ab2b500da8467b9e71fd1d4ae46d1e36d211737c4209eb008b84f056e4f450a0'},
 'v3_q_certificate': {'bytes': 6000,
                      'path': '/tmp/wsp-bd7197-root-recovery/numeric_completion_v3/actual_once/PREFIX_Q_CERTIFICATE.json',
                      'sha256': 'c4a9a59142277f56c78af65858420327c253a21efd664e0c47f9708a2f056963'},
 'v3_run_intent': {'bytes': 2804,
                   'path': '/tmp/wsp-bd7197-root-recovery/numeric_completion_v3/actual_once/RUN_INTENT.json',
                   'sha256': '6255c2a38bb9649ef9f27a3591858808aa18f5df281a06b6cf6d27f9e1e4bfaa'},
 'v3_source_freeze': {'bytes': 24777,
                      'path': '/tmp/wsp-bd7197-root-recovery/numeric_completion_v3/NUMERIC_FREEZE.json',
                      'sha256': '782fbee60f38c4af241fb8e735f742fed40e3a704e8d55791ca5c6cc8c74ce90'},
 'v3_source_review': {'bytes': 6677,
                      'path': '/tmp/wsp-bd7197-root-recovery/numeric_completion_v3/INDEPENDENT_SOURCE_REVIEW.json',
                      'sha256': 'ab58a952eeb6bcd8ea4e21a4ea3efcfe716f45d19d63e5ff9b8f4d20d390adf6'},
 'v3_stage_intent': {'bytes': 664,
                     'path': '/tmp/wsp-bd7197-root-recovery/numeric_completion_v3/actual_once/NUMERIC_INTENT.json',
                     'sha256': 'a8eac14aaa405bf6e27f437dedb222044ccc3b9b3504d3a2b1f614badf833bb5'},
 'v3_stage_result': {'bytes': 1109,
                     'path': '/tmp/wsp-bd7197-root-recovery/numeric_completion_v3/actual_once/NUMERIC_STAGE_RESULT.json',
                     'sha256': 'b643be253aff7a4f4045ab1475a808a45ec1a84d2972537bf77c6801c8f2c47d'},
 'v3_transport_result': {'bytes': 970,
                         'path': '/tmp/wsp-bd7197-root-recovery/numeric_completion_v3/EXTERNAL_TERMINAL_OBSERVATION.json',
                         'sha256': 'acfcf6eff446aba0f51f31dd1721ce8181f31d4ec63798b932cb1752aa2c2e3a'}}

COMPOSITE_ROLES = frozenset(ASSET_DESCRIPTORS)
BINARY_ROLES = frozenset({"audit_artifact","continuation_artifact","v3_artifact","original_failed_zip","fresh_episodes","prefix1472","suffix64","original_cold_inputs","old_fields","hcsn_fields","ewma_fields"})
AUDIT_ID = "bd719729-saved-numeric-audit-v4-LOCAL-once"
V2_ID = "bd719729-fresh-positive-continuation-v2-LOCAL-once"
V3_ID = "bd719729-numeric-completion-v3-LOCAL-once"


def value(raw, role):
    return O.strict_json(raw[role])


def finite(number):
    return type(number) in (int, float) and math.isfinite(number)


def verify_archive(raw):
    """This consumer admits only the already reviewed, exact completed artifacts."""
    O.need(COMPOSITE_ROLES <= set(raw), "Every explicit composite asset is required")
    for role, descriptor in ASSET_DESCRIPTORS.items():
        data = raw[role]
        O.need(type(data) is bytes and len(data) == descriptor["bytes"]
               and O.digest(data) == descriptor["sha256"],
               "Exact reviewed composite bytes changed: " + role)
    f = value(raw, "audit_source_freeze")
    review = value(raw, "audit_source_review")
    O.need(f["schema"] == "hepta.saved-data-audit-freeze.bd7197.v4"
           and f["execution_id"] == AUDIT_ID and len(f["bound_files"]) == 146
           and f["scientific_dispatches_at_freeze"] == f["production_writes"] == 0
           and f["main_and_cold_replay"] is False
           and f["original_three_failures_preserved"] is True,
           "The completed independent audit freeze changed")
    O.need(review["review_pass"] is True
           and review["freeze_sha256"] == O.digest(raw["audit_source_freeze"]),
           "The v4 source review does not bind its frozen source")
    root = Path(f["root"])
    O.need(root.is_absolute() and ".." not in root.parts, "Fixed absolute historical root required")
    with P.open_archive(raw["audit_artifact"]) as z:
        for role, member in ARCHIVE_ROLES.items():
            O.need(P.bounded_member(z, member) == raw[role],
                   "Exact top-level archive role mismatch: " + role)
        names = set()
        for item in f["bound_files"]:
            O.need(type(item) is dict and set(item) == {"path", "bytes", "sha256"}
                   and item["path"] not in names and type(item["bytes"]) is int
                   and 0 <= item["bytes"] <= O.MAX_FILE and O.sha_string(item["sha256"]),
                   "Unique bounded historical source descriptors required")
            names.add(item["path"])
            path = Path(item["path"])
            if not path.is_relative_to(root):
                O.need(path == Path("/usr/bin/timeout")
                       and item["sha256"] == "6ca1891dfc0b05d7680770c2884c0391b92467c7bb6500a5c84677e6481739f1",
                       "Unexpected external executable identity")
                continue
            data = P.bounded_member(z, "bound_inputs/" + path.relative_to(root).as_posix())
            O.need(len(data) == item["bytes"] and O.digest(data) == item["sha256"],
                   "The 146-file reviewed source/data freeze differs from archived bytes")
        manifest = value(raw, "audit_artifact_manifest")
        expected_members = {"actual/ARTIFACT_MANIFEST.json"}
        for item in manifest["files"]:
            member = "actual/" + item["path"]
            O.need(member not in expected_members, "Duplicate actual artifact descriptor")
            expected_members.add(member)
            data = P.bounded_member(z, member)
            O.need(len(data) == item["bytes"] and O.digest(data) == item["sha256"],
                   "Actual saved audit artifact differs from its manifest")
        O.need({name for name in z.namelist() if name.startswith("actual/")} == expected_members,
               "Actual audit archive contains missing or unexpected files")
        n = value(raw, "fresh_check")
        for j in range(128):
            cert = O.strict_json(P.bounded_member(z, "actual/verified_pairs/PAIR_" + format(j, "03d") + ".json"))
            c = cert["actual_reference_counters"]
            O.need(cert["schema"] == "hepta.saved-audit-verified-pair.v4"
                   and cert["execution_id"] == AUDIT_ID and cert["scenario_index"] == 5
                   and cert["pair"] == j and cert["complete_tail_rows"] == 2 * (j + 1)
                   and cert["family_statistics_pending"] is True
                   and cert["adapter_freeze_sha256"] == O.digest(raw["audit_source_freeze"])
                   and cert["source_result_sha256"] == O.digest(raw["fresh_results"])
                   and (c["reference_histories_completed"], c["reference_event_updates"],
                        c["reference_hypothesis_updates"], c["deterministic_generator_replays"])
                       == (128 + 2 * (j + 1), 8192 + 192 * (j + 1), 98304 + 2304 * (j + 1), 2 * (j + 1)),
                   "A persisted complete-pair certificate has a different identity or count")
        O.need(cert["maximum_q_error_exact_hex"] == n["maximum_q_error_exact_hex"]
               and cert["actual_reference_counters"] == n["reference_counters"],
               "The final numeric summary differs from the last complete-pair certificate")
    independent = value(raw, "actual_numeric_review")
    O.need(independent["schema"] == "hepta.saved-numeric-audit.actual-independent-review.v4"
           and independent["review_pass"] is True
           and all(independent["admission"][k] is True for k in
                   ("numeric_admitted", "identity_admitted", "accounting_admitted", "provenance_admitted", "shadow_input_origin_ready"))
           and independent["admission"]["quality_adoption_admitted"] is False
           and independent["admission"]["production_adoption_count"] == 0,
           "Independent actual numeric/provenance/accounting admission is missing")
    return f


def external_terminal(raw, prefix, expected_exit):
    terminal = value(raw, prefix + "_owner_terminal")
    observation = value(raw, prefix + "_transport_result")["terminal_observation"]
    O.need(type(observation["exit_code"]) is int and observation["exit_code"] == expected_exit
           and observation.get("session_id") is None
           and O.strict_json(observation["output"].strip()) == terminal
           and terminal["returncode"] == expected_exit
           and terminal["absolute_outer_deadline_pass"] is True
           and terminal["actual_execution_sha256"] == O.digest(raw[prefix + "_actual"])
           and terminal["artifact_sha256"] == O.digest(raw[prefix + "_artifact"])
           and terminal["artifact_bytes"] == len(raw[prefix + "_artifact"])
           and terminal["production_writes"] == 0,
           "The external process exit does not authenticate the actual owner terminal")
    return terminal


def stage(raw, receipt, result_role, intent_role, name, code, completed):
    s, intent = value(raw, result_role), value(raw, intent_role)
    O.need(s == receipt["stages"][name] and s["name"] == name
           and s["returncode"] == code and s["leaf_reaped"] is True
           and s["same_payload_group_required"] is True
           and s["pgid"] == s["owner_pgid"] == receipt["payload_pgid"]
           and intent["status"] == "intent"
           and all(s[k] == v for k, v in intent.items() if k != "status"),
           "A physical phase or original unique intent differs")
    for key in ("entry_monotonic", "after_intent_fsync_monotonic", "spawn_return_monotonic",
                "exit_monotonic", "absolute_deadline_monotonic", "elapsed_seconds"):
        O.need(finite(s[key]), "Finite physical phase measurements required")
    O.need(s["entry_monotonic"] <= s["after_intent_fsync_monotonic"] <= s["spawn_return_monotonic"] <= s["exit_monotonic"]
           and s["elapsed_seconds"] == s["exit_monotonic"] - s["entry_monotonic"],
           "Physical phase chronology or elapsed arithmetic differs")
    O.need(s["status"] == ("completed" if completed else "failed")
           and s["deadline_pass"] is completed,
           "Failed phase cannot be silently promoted to success")
    if completed:
        O.need(s["exit_monotonic"] <= s["absolute_deadline_monotonic"], "Completed phase exceeded its deadline")
    return s


def verify_physical(raw, f):
    old, v2, v3, audit = (value(raw, name) for name in
        ("original_failed_execution", "continuation_actual", "v3_actual", "audit_actual"))
    O.need(old["status"] == "failed" and old["main_timed_out"] is True
           and "main_exit_code" not in old and old["counts_finalized"] is False,
           "Original failed execution must remain unfinalized with absent main-exit field")
    for prefix, receipt, identity, seconds in (
        ("continuation", v2, V2_ID, 75.852725168), ("v3", v3, V3_ID, 41.54623983300007)):
        O.need(receipt["execution_id"] == identity and receipt["status"] == "failed"
               and receipt["counts_finalized"] is False
               and receipt["new_scientific_seconds_to_failure_including_cleanup"] == seconds,
               "A preserved failed attempt was changed")
        external_terminal(raw, prefix, 1)
    O.need(v2["original_outer_receipt_original_bytes_restored"] is False
           and v2["original_main_exit_code_recorded"] is False,
           "Missing historical outer evidence must not be invented")
    stage(raw, v2, "main_stage_result", "main_stage_intent", "main", 0, True)
    stage(raw, v2, "cold_stage_result", "cold_stage_intent", "cold", 0, True)
    stage(raw, v2, "checker_stage_result", "checker_stage_intent", "checker", -15, False)
    stage(raw, v3, "v3_stage_result", "v3_stage_intent", "numeric", -15, False)
    prior, third = value(raw, "prior_checker"), value(raw, "v3_checkpoint")
    O.need(prior["status"] == third["status"] == "running"
           and prior["mechanical_checks_pass"] is third["mechanical_checks_pass"] is False
           and prior["reference_counters"]["reference_histories_completed"] == 1024
           and third["reference_counters"]["reference_histories_completed"] == 768
           and "maximum_q_error_upper" not in prior and "maximum_q_error_upper" not in third,
           "Partial checker checkpoints must retain their missing global error certificate")
    external_terminal(raw, "audit", 0)
    s = stage(raw, audit, "audit_stage_result", "audit_stage_intent", "numeric", 0, True)
    O.need(audit["schema"] == "hepta.saved-audit-physical-execution.v4"
           and audit["execution_id"] == AUDIT_ID and audit["status"] == "completed"
           and audit["counts_finalized"] is True
           and audit["original_360_second_contract_status"] == "CLOSED_FAILED"
           and audit["original_three_failed_executions_preserved"] is True
           and audit["scientific_dispatches"] == 1 and audit["scientific_retries"] == 0
           and audit["main_replays"] == audit["cold_replays"] == audit["core_calls"] == audit["production_writes"] == 0
           and audit["freeze_sha256"] == O.digest(raw["audit_source_freeze"])
           and audit["review_sha256"] == O.digest(raw["audit_source_review"])
           and audit["environment"] == f["environment"] and audit["budget"] == f["budget"],
           "The new saved-data audit physical identity differs")
    intent, outer = value(raw, "audit_run_intent"), value(raw, "audit_outer_intent")
    O.need(intent["status"] == "preparing" and intent["stages"] == {}
           and intent["counts_finalized"] is False and intent["execution_id"] == AUDIT_ID
           and audit["run_intent_sha256"] == O.digest(raw["audit_run_intent"])
           and outer["execution_id"] == AUDIT_ID and outer["freeze_sha256"] == audit["freeze_sha256"]
           and outer["review_sha256"] == audit["review_sha256"]
           and outer["outer_deadline_monotonic"] == audit["outer_deadline_monotonic"],
           "The new single-dispatch intents do not bind this physical execution")
    command, template = audit["actual_outer_command"], outer["command_template"]
    O.need(command[:3] == template[:3] == ["/usr/bin/timeout", "--signal=TERM", "--kill-after=2s"]
           and command[4:] == template[4:] and template[3] == "COMPUTE_AFTER_FSYNC"
           and command[3].endswith("s") and finite(float(command[3][:-1]))
           and 0 < float(command[3][:-1]) <= 180,
           "The actual outer duration must be recomputed after intent fsync")
    start, end = audit["science_start_monotonic"], audit["science_end_monotonic"]
    O.need(all(finite(x) for x in (start, end, audit["leaf_deadline_monotonic"], audit["outer_deadline_monotonic"]))
           and start <= s["entry_monotonic"] <= s["exit_monotonic"] <= end
           and audit["new_scientific_seconds"] == end - start <= 120
           and audit["leaf_deadline_monotonic"] == min(start + 120, audit["outer_deadline_monotonic"] - 10)
           and s["absolute_deadline_monotonic"] == audit["leaf_deadline_monotonic"],
           "The separate 120-second audit budget must include spawn/import and stage finalization")
    actual_prior = old["wrapper_seconds"] + v2["new_scientific_seconds_to_failure_including_cleanup"] + v3["new_scientific_seconds_to_failure_including_cleanup"]
    O.need(abs(audit["prior_scientific_seconds"] - actual_prior) <= 1e-10
           and audit["total_scientific_seconds"] == audit["prior_scientific_seconds"] + audit["new_scientific_seconds"]
           and actual_prior < 360 and audit["total_scientific_seconds"] > 360,
           "New independent audit cost must not retroactively satisfy the failed 360-second protocol")
    for key, role in (("numeric_result_sha256", "fresh_check"), ("cumulative_counts_sha256", "cumulative_counters"),
                      ("g4_q_gap_certificate_sha256", "audit_q_certificate")):
        O.need(audit[key] == O.digest(raw[role]), "Physical result SHA binding differs")
    return audit


def verify_panel_and_counts(raw, f, audit, original_freeze):
    r, n, m, cold, original = (value(raw, role) for role in
        ("fresh_results", "fresh_check", "main_actual", "panel_cold_result", "original_failed_results"))
    O.need(m["status"] == "completed" and m["execution_id"] == V2_ID
           and m["completed_histories"] == m["input_generation_attempts"] == m["inputs_generated"] == 64
           and m["reused_rows"] == 1472 and m["scheduled_pair_batches"] == 32
           and m["outside_frozen_schedule_seed_identities"] == 0
           and m["original_failed_execution_preserved"] is True
           and m["field_selection"] is False
           and m["ledger"]["core_calls_completed"] == m["ledger"]["core_call_attempts"] == 12544
           and m["ledger"]["bayes_updates_completed"] == 6144
           and m["ledger"]["hypothesis_updates_completed"] == 73728
           and cold["ledger"]["core_calls_completed"] == cold["ledger"]["core_call_attempts"] == 130
           and cold["ledger"]["bayes_updates_completed"] == 64
           and cold["ledger"]["hypothesis_updates_completed"] == 768
           and cold["prediction"] == value(raw, "panel_cold_expected"),
           "The only new model work must remain 64 original rows and one original cold replay")
    for key, role in (("prefix_sha256", "prefix1472"), ("suffix_sha256", "suffix64"),
                      ("unique_panel_result_sha256", "fresh_results"), ("unique_panel_episodes_sha256", "fresh_episodes")):
        O.need(m[key] == O.digest(raw[role]), "Actual main result artifact SHA differs")
    O.need(r["record_kind"] == "LOGICAL_UNIQUE_PANEL_PROJECTION_NOT_PHYSICAL_EXECUTION_RECEIPT"
           and r["projection_schema"] == "hepta.logical-unique-panel.bd7197.v2"
           and r["physical_execution_id"] == V2_ID and r["execution_id"] == V2_ID + "-logical-unique-panel"
           and r["status"] == "completed" and r["completed_episodes"] == 1536
           and r["seed_pairs_started"] == 768
           and r["input_generation_attempts"] == r["inputs_generated"] == 1536
           and r["elapsed_seconds"] is None and r["maximum_rss_bytes"] is None
           and all(v is None for k, v in r["ledger"].items() if k.endswith("_seconds"))
           and r["original_failed_science_execution_id"] == original["execution_id"]
           and r["original_failed_result_sha256"] == O.digest(raw["original_failed_results"])
           and r["original_failed_execution_sha256"] == O.digest(raw["original_failed_execution"])
           and r["prefix_sha256"] == O.digest(raw["prefix1472"])
           and r["suffix_sha256"] == O.digest(raw["suffix64"]),
           "Unique logical panel must preserve failed physical provenance and null projected timing")
    O.need(r["ledger"]["core_calls_completed"] == r["ledger"]["core_call_attempts"] == 251904
           and r["ledger"]["bayes_updates_completed"] == 122880
           and r["ledger"]["hypothesis_updates_completed"] == 1474560
           and all(r["summaries"][family] == original["summaries"][family] for family in O.FAMILIES[:5]),
           "Logical panel counts or inherited summaries changed")
    plain = P.gzip_plain(raw["fresh_episodes"], completed=True)
    O.need(plain == raw["prefix1472"] + raw["suffix64"] and plain.count(b"\n") == 1536
           and raw["suffix64"].endswith(b"\n") and raw["suffix64"].count(b"\n") == 64,
           "Complete panel must preserve original prefix bytes and append exactly the fixed 64 rows")
    O.need(n["schema"] == "hepta.saved-data-numeric-audit.bd7197.v4"
           and n["execution_id"] == AUDIT_ID and n["status"] == "completed"
           and n["original_bounded_contract_status"] == "CLOSED_FAILED"
           and n["original_checker_status_retained"] == "running_checkpoint_not_completion"
           and n["separate_new_audit_budget_seconds"] == 120
           and n["mechanical_checks_pass"] is n["q_reference_tolerance_pass"] is n["composite_numeric_qualification_pass"] is True
           and n["inherited_completed_mechanical_prefix_rows"] == 1280
           and n["inherited_completed_statistic_families"] == 5
           and n["gap_q_rows_recomputed"] == n["completed_tail_rows"] == 256
           and n["pair_checkpoints_completed"] == n["mirrored_integer_references_derived"] == 128
           and n["actual_dyadic_readout_calls"] == n["tail_readout_enclosure_checks"] == 4096
           and n["tail_bootstrap_invocations"] == 1
           and n["ideal_q_decision_ambiguous"] == {"hcsn": 0, "ewma": 0}
           and n["exact_bank_vs_float_decision_changes"] == 0
           and finite(n["maximum_q_error_upper"]) and 0 <= n["maximum_q_error_upper"] <= 1e-12
           and n["original_global_observed_maximum_readout_bound_restored"] is False
           and n["original_three_failed_executions_preserved"] is True,
           "The independent v4 numeric result cannot masquerade as an old checker completion")
    O.need(all(n[k] == 0 for k in ("model_calls", "core_calls", "lp_calls", "optimizer_calls", "cold_replays",
                                  "new_independent_seeds", "prefix_readout_evaluations", "prefix_bootstrap_invocations", "production_writes")),
           "Saved-data audit must not introduce model, candidate, cold or new-seed work")
    O.need(n["source_identity"] == r["source_identity"] == m["source_identity"] == cold["source_identity"]
           and n["original_source_freeze_sha256"] == r["source_freeze_sha256"] == O.digest(raw["fresh_source_freeze"])
           and n["admission_identity"] == r["admission_identity"] == m["admission_identity"] == cold["admission_identity"] == original_freeze["admission_identity"]
           and r["admission_identity"]["admission_manifest_sha256"] == O.ADMISSION_SHA
           and r["source_sha256"] == m["source_sha256"] == cold["source_sha256"] == original_freeze["source_sha256"]
           and n["science_execution_id"] == r["execution_id"]
           and n["result_sha256"] == O.digest(raw["fresh_results"])
           and n["inherited_first1024_q_certificate_sha256"] == O.digest(raw["v3_q_certificate"])
           and n["g4_q_gap_certificate_sha256"] == O.digest(raw["audit_q_certificate"])
           and n["prefix_checkpoint_sha256"] == O.digest(raw["v3_checkpoint"]),
           "Original fields, logical panel and independent numeric composition identities differ")
    O.need(all(r[k] == 0 for k in ("lp_calls", "optimizer_calls", "calibration_calls", "new_candidate_materializations"))
           and r["field_selection"] is False
           and all(r[k] is True for k in ("source_unchanged", "field_unchanged", "freeze_unchanged")),
           "Frozen field selection or scientific source was changed")
    task = r["task_admission"]
    O.need(set(task) == set(O.REPRESENTATIONS), "Two original task-gate groups required")
    independent = value(raw, "actual_numeric_review")
    for rep in O.REPRESENTATIONS:
        gate = task[rep]
        O.need(set(gate["gates"]) == set(O.FAMILIES)
               and all(type(v) is bool for v in gate["gates"].values())
               and gate["finite_panel_budget_pass"] is all(gate["gates"].values())
               and gate["deployment_adopted"] is gate["population_noninferiority_claimed"] is False
               and n["field_qualification"][rep]["ideal_q_decision_stability_pass"] is True
               and n["field_qualification"][rep]["finite_panel_budget_pass"] is gate["finite_panel_budget_pass"]
               and n["field_qualification"][rep]["combined_finite_panel_and_numeric_pass"] is gate["finite_panel_budget_pass"],
               "Numerical validity must retain every original quality gate")
        for family in O.FAMILIES:
            O.need(gate["gates"][family] is independent["quality"]["all_12_gates"][rep + "/" + family]["passed"],
                   "A saved original task gate differs from independent review")
        qualification = value(raw, rep + "_qualification")
        O.need(qualification["status"] == "completed" and qualification["accepted"] is qualification["guard_completed"] is True
               and qualification["head_readout_rows_completed"] == 354
               and qualification["candidate_array_sha256"] == O.ARRAYS[rep + "_nonnegative_residual"][2],
               "Exact stored candidate field qualification differs")
    O.need(value(raw, "candidate_independent_review")["review_pass"] is True,
           "Independent stored-field guard review missing")
    counts = value(raw, "cumulative_counters")
    expected_new = dict(core_calls=0,integer_reference_histories=384,integer_reference_events=32768,
        integer_reference_hypotheses=393216,derived_exact_mirror_references=128,generator_replays=256,
        tail_readout_enclosures=4096,bootstrap_invocations=1)
    O.need(counts["schema"] == "hepta.saved-audit-cumulative-counts.v4" and counts["execution_id"] == AUDIT_ID
           and counts["actual_new"] == f["expected_new_actual"] == expected_new == independent["actual_new"]
           and counts["original_360_second_contract_status"] == "CLOSED_FAILED"
           and counts["new_audit_separate_budget_seconds"] == 120
           and counts["unique_counts_are_not_actual_cumulative_counts"] is True
           and counts["logical_unique_reference_histories"] == 1536
           and counts["logical_unique_panel_core_calls"] == 252034
           and counts["cumulative_actual_core_bounds"] == [252230,252426]
           and counts["derived_exact_mirror_references_new"] == 128
           and counts["derived_exact_mirror_references_cumulative"] == 640
           and counts["new_scientific_seconds"] == audit["new_scientific_seconds"]
           and counts["total_scientific_seconds"] == audit["total_scientific_seconds"],
           "Logical unique counts must not replace actual cumulative costs")
    for key, expected in {
        "cumulative_actual_integer_reference_histories":[2176,2688],
        "cumulative_actual_integer_reference_events":[172032,212992],
        "cumulative_actual_integer_reference_hypotheses":[2064384,2555904],
        "cumulative_actual_generator_replays":[1536,2048],
        "cumulative_actual_checker_bootstraps":[6,8],
        "cumulative_actual_readout_enclosures":[24576,32768]}.items():
        O.need(counts[key] == expected == independent["cumulative_actual_intervals"][key],
               "Actual killed-checker interval or new audit count changed")
    c = n["reference_counters"]
    O.need((c["reference_histories_completed"],c["reference_event_updates"],c["reference_hypothesis_updates"],c["deterministic_generator_replays"])
           == (384,32768,393216,256), "Actual v4 reference counters differ")
    O.need(audit["field_qualification"] == n["field_qualification"]
           and audit["composite_numeric_qualification_pass"] is True,
           "Actual owner numeric summary differs from its completed audit")
    return dict(original_task_gates={rep:task[rep]["gates"] for rep in O.REPRESENTATIONS},
        all_original_task_gates=all(task[rep]["finite_panel_budget_pass"] for rep in O.REPRESENTATIONS),
        composite_numeric_qualification=True,science_execution_id=r["execution_id"],
        original_fresh_provider=r["provider"],fresh_source_freeze_sha256=O.digest(raw["fresh_source_freeze"]),
        fresh_protocol_sha256=O.FRESH_PROTOCOL_SHA,source_identity=original_freeze["source_sha256"],
        summaries=r["summaries"],cumulative_accounting=counts)


def validate_composite_chain(raw):
    f = verify_archive(raw)
    audit = verify_physical(raw, f)
    original_freeze = P.validate_original(raw)
    meta = verify_panel_and_counts(raw, f, audit, original_freeze)
    meta.update(origin_kind="three-preserved-failures-plus-v4-independent-saved-data-audit",
        numerical_record_schema="hepta.saved-data-numeric-audit.bd7197.v4",
        numeric_record_is_original_checker_completion=False,
        physical_continuation=dict(execution_id=AUDIT_ID,status="completed",
            source_freeze_sha256=O.digest(raw["audit_source_freeze"]),
            actual_execution_sha256=O.digest(raw["audit_actual"]),
            original_failed_execution_sha256=O.digest(raw["original_failed_execution"]),
            continuation_v2_status="failed",numeric_completion_v3_status="failed",
            numerical_audit_v4_status="completed",original_360_second_contract_status="CLOSED_FAILED",
            numerical_record_schema="hepta.saved-data-numeric-audit.bd7197.v4",
            numeric_record_is_original_checker_completion=False,new_audit_separate_budget_seconds=120,
            new_scientific_seconds=audit["new_scientific_seconds"],
            all_attempts_scientific_seconds=audit["total_scientific_seconds"],
            original_outer_receipt_original_bytes_restored=False))
    return meta
