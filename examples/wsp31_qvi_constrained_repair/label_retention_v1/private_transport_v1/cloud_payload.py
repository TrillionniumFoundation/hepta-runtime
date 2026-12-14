"""One frozen Kaggle CPU transport; four formal private inputs; no science retry or fallback."""
from pathlib import Path, PurePosixPath
from concurrent.futures import ThreadPoolExecutor, as_completed
import datetime
import hashlib
import json
import os
import platform
import resource
import re
import stat
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
import urllib.request
import zipfile

CONFIG = json.loads(r'''{"schema":"wsp31-label-private-input-cloud-transport-pins-v1","scientific_protocol_sha256":"a6226b3b8fa3036094586efbe627f1c886d27b6dc2ae1c3cd2391aba0cf9716d","upstream_scientific_protocol_sha256":"f448b7a342e79096c83fbb28fcc0d8c310a2cf7860733487a3e9212d7cc6ee57","source_repository":"TrillionniumFoundation/hepta-runtime","source_git_prefix":"examples/wsp31_qvi_constrained_repair","source_commit":"dde2f21f7cc772794269d1d7e84b9b772e0568b3","source_files":[{"path":"CONTROL_QUALIFICATION_SEAL.json","bytes":1261,"sha256":"5f9fc4e7975eb30fc6c08aa3a903371111894de2cc21699e0511a26ef2eab742"},{"path":"EXECUTION_CONTRACT.md","bytes":3177,"sha256":"a760a69edeca6c5e5ba7258dbe427a04e35c4cdd83cb7f5934166bf371d828d3"},{"path":"FULL_FORWARD_EXECUTION.md","bytes":6447,"sha256":"d4a153b441e6cbc3930af3b6acb5c8c8ba8d80f203697afd70e9b61e991ccb5b"},{"path":"PROTOCOL_FROZEN.json","bytes":16657,"sha256":"f448b7a342e79096c83fbb28fcc0d8c310a2cf7860733487a3e9212d7cc6ee57"},{"path":"QUALIFICATION_PROTOCOL.json","bytes":765,"sha256":"384a226b4df84c21626954a7dfdeec51b5cb389aaaf0dc1248cefe0e775e5686"},{"path":"QUALIFICATION_SOURCE_SEALED.json","bytes":624,"sha256":"73935d3bee618713eeea9b7a1f612eddfa7f4e4ebe4f9bf83277c0209cf9d703"},{"path":"QUALIFICATION_V2_PROTOCOL.json","bytes":833,"sha256":"f2dffbb27f5ef912076254a3ed90c12c26dd3cf53197d917f2ff9df568ec5b0e"},{"path":"QUALIFICATION_V2_SOURCE_SEALED.json","bytes":766,"sha256":"c50817da08e5c6e75b307c37909e684e68d615acf8612d878d9f7601b54fce15"},{"path":"certificates.py","bytes":5094,"sha256":"f85f995dc8fb9f20f0af4658c8662416967c74348f26a2f65caab0cc0b2e9f98"},{"path":"certificates_v2.py","bytes":2875,"sha256":"ceba88b4a173501d298238f6022e8600f9bcb45348b3e79cc13ea4d58d59d80c"},{"path":"evidence/CONTROL_QUALIFICATION.json","bytes":1293,"sha256":"a0df85e7b2fe4df5d432b7ecbfb3701fc564ecb6d5cb06cfccc2d0e6c39a495b"},{"path":"evidence/CONTROL_QUALIFICATION_ATTEMPT.json","bytes":763,"sha256":"a265f5064849001b707080e04b9c3aa7ccefc564696a21fa97e902a15ad8ff04"},{"path":"evidence/CONTROL_QUALIFICATION_EXECUTION.json","bytes":2566,"sha256":"96658ec275b1208f25faea11e76e3918025099e17b425166a193c425ba2fb4db"},{"path":"evidence/INDEPENDENT_REVIEW_RUNNER_V1.json","bytes":12562,"sha256":"f6d82f53a88dc9d410b3a61f70cec3bc75b59a6650dc1a16ba86f56d3c724270"},{"path":"evidence/INDEPENDENT_REVIEW_RUNNER_V1.md","bytes":5383,"sha256":"f18b3964c6bc48e2125f07e5b35dbfdc61d890390db815537bcb2249b122f3b1"},{"path":"evidence/INDEPENDENT_REVIEW_V1.json","bytes":4066,"sha256":"7ad0c2e49a611154b71cbec1493dd1277972cb942b24597235e81d7940816e60"},{"path":"evidence/INDEPENDENT_REVIEW_V1.md","bytes":9631,"sha256":"7d296bddd3e9bd5a1c436c9d7123c0b011af0643ed64e640e6bc51b5178404b1"},{"path":"evidence/INDEPENDENT_REVIEW_V2.json","bytes":3098,"sha256":"96f2f6d68c352d3108b4c9dd32d661bc5b375ac85004b80c26615785a7e31bdd"},{"path":"evidence/INDEPENDENT_REVIEW_V2.md","bytes":5586,"sha256":"aff0714c471d723bee97d60a012ca6beca7d1f9e430f1166d062ae63c012bfcf"},{"path":"evidence/PUBLIC_SOURCE_ACCESS_20261214.json","bytes":8901,"sha256":"fb3ed5710ef7ee68939a4b83191133cf59e36a9ad302cbe5a9400804047aebe3"},{"path":"evidence/QUALIFICATION.json","bytes":53407,"sha256":"80f59487b7f0d7a2209d5a12b149cc4219abe3a07b7adaaac79711a98b1bb65d"},{"path":"evidence/QUALIFICATION_EXECUTION.json","bytes":750,"sha256":"d09b4fa98114fc4d25e2fecdac19d0b4bf4b8d9dd8de42e4641ab694c8b3d72f"},{"path":"evidence/QUALIFICATION_V2.json","bytes":45099,"sha256":"a47d1b79e9226c5e80385997638f3825c0690b3a22a56325f3cf5d9dc6b3a105"},{"path":"evidence/QUALIFICATION_V2_ATTEMPT.json","bytes":823,"sha256":"384200ad07bb6b17a5c0900809dcb2c95692c2112e14f48a40d41eb602da0e1a"},{"path":"evidence/QUALIFICATION_V2_EXECUTION.json","bytes":896,"sha256":"fbd1d999739cd0cc44318703dc7ba30445ed86bc99a69b4fe9272118d468f6cc"},{"path":"evidence/control_qualification.stderr.log","bytes":0,"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},{"path":"evidence/control_qualification.stdout.log","bytes":1077,"sha256":"0dd817497d3d8b8b8033e51d9c13313fee6dc3a3be7df75aa324da8a02d938c5"},{"path":"evidence/qualification.stderr.log","bytes":0,"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},{"path":"evidence/qualification.stdout.log","bytes":78,"sha256":"0fd0a345b86c07c8fb0367d40433983eac9eedd9ba239127f23fa45afa0dd0cc"},{"path":"evidence/qualification_v2.stderr.log","bytes":0,"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},{"path":"evidence/qualification_v2.stdout.log","bytes":95,"sha256":"12f5547b9fdb1c471213a10121dbf37f1c67cb1c860199b85934b6ece6640ce4"},{"path":"freeze_protocol.py","bytes":11097,"sha256":"280ef52d771fd0e03348d7cc1c2b34d66b8187a8532580cd2e59d84bb94985cd"},{"path":"full_forward.py","bytes":8342,"sha256":"bb84b494580a14b5e6e192a2f782aee95a1bc5e46c00019dbbc78750178fe1b6"},{"path":"highs_adapter.py","bytes":4948,"sha256":"f5ae30bf1605e0364bd452aa795bffe2a29e9ce3bed5abf082ac9b8b9e4d48d4"},{"path":"highs_adapter_v2.py","bytes":8457,"sha256":"3af8946a2edeb3c091f44ddd09d3467d658f385e407671bc2efc7e17cacd8d6b"},{"path":"input_binding.py","bytes":2846,"sha256":"fa2ed25562211569077be1e0aef43b4a9305a64865e409ee70bd007a23aca8f4"},{"path":"qualify.py","bytes":5261,"sha256":"1f3ebd7f17f6bc27521e56688e550706c7592e5a55df0bd10080bcd1bfede1ef"},{"path":"qualify_control.py","bytes":5165,"sha256":"0040fc5500f19430a37f53868004c47f636228d5c979a9d8fb6d48fc7f528085"},{"path":"qualify_v2.py","bytes":7075,"sha256":"0f84c881a43bd1e67cd1934affa4a836a6bc27e196774c452bb557a17beab4c9"},{"path":"repair_case.py","bytes":13346,"sha256":"601d568a3597b76ff2a083968bf5c2d63786119f420578990bef3fddf09e5a4e"},{"path":"repair_problem.py","bytes":3520,"sha256":"0b642b87e706c7d368594e2122a0045623a0e20446bbea019a38393689602885"},{"path":"run_repair.py","bytes":8695,"sha256":"bd0623f3f761bb1509850ba1e07dc581422c7894d34dbb98bc6465c151ea2c7a"},{"path":"vendor/OLD_PROTOCOL_FROZEN.json","bytes":15369,"sha256":"a5d1048606acb94f099cc7f75e8d853eaff53c77e5489773a417454a4f239d23"},{"path":"vendor/profile_runtime.py","bytes":5052,"sha256":"703e2d526d03b2a11aa8f941283285c12ef9b09349aeb99b7e7506447d9098e5"},{"path":"vendor/qvi_io.py","bytes":12863,"sha256":"7789d463f1a411c47fd8e0c3e338853759be18cf2af7c974acd3c0bd7f58080d"},{"path":"label_retention_v1/GATE_AMENDMENT_V2.md","bytes":1522,"sha256":"41661d6a014dd2ea022d77e2f80a46fb6bef070f67ec2282df4adac68817f2c8"},{"path":"label_retention_v1/PROTOCOL_TEMPLATE.json","bytes":7311,"sha256":"bd92be01afc6cf46d236157bd99e1d41f11c1dce4da189836619867e1f26fa16"},{"path":"label_retention_v1/QUALIFICATION_PLAN.json","bytes":1559,"sha256":"79a309f3ed023df389bc5b2f3f22db1187fa20b0ea82df730167bd601ed895aa"},{"path":"label_retention_v1/QUALIFICATION_SOURCE_SEALED.json","bytes":2342,"sha256":"d3703b762a6e23421931e434a3d7a49a042bb016cb8dc24aa4df7a7d030be6ff"},{"path":"label_retention_v1/bindings.py","bytes":3415,"sha256":"239ebcd50b6da48659c9bf042d88e49e4fac2cedbd32e3d8b7e99e08b4ec210b"},{"path":"label_retention_v1/label_case.py","bytes":12603,"sha256":"6d4f9202ced59c17d81f44bb86095307204fd78db123e735d3638c827b4c6065"},{"path":"label_retention_v1/label_certificates.py","bytes":2266,"sha256":"af09d718286cde6613f8e0e8a19c14b004eb8c1c0f4fb0f3e8edfa9695339b34"},{"path":"label_retention_v1/label_problem.py","bytes":2940,"sha256":"ebe8f082b1d4d1e50404ed6d512f4a246f49c7ec6531e6a62a3134667c245169"},{"path":"label_retention_v1/qualify_label.py","bytes":8540,"sha256":"12f7151aca426895ed84aaee91333b5c21adbcb750d4119521ee3c67dd015765"},{"path":"label_retention_v1/quality_gate.py","bytes":2338,"sha256":"d24d2d4f3cd3cab669225159f42511abcfe0e40c02ace93ac6405f988aee832c"},{"path":"label_retention_v1/retained_baselines.py","bytes":4235,"sha256":"614b51fbb1786c5a71f75588f7fa934b700880af5f1090e4afc143158aae3efc"},{"path":"label_retention_v1/run_label_repair.py","bytes":8952,"sha256":"8ced5f06a7f1f63b9406f469bee4b2ccb56648e9b754eb1370f0f973487e6a7b"},{"path":"label_retention_v1/seal_sources.py","bytes":3013,"sha256":"f01f81f4fbe8193fb7e684d43126750e85f5732ba3816b2a3b78ef95c9c11848"},{"path":"label_retention_v1/QUALIFICATION_ATTEMPT.json","bytes":568,"sha256":"906b7df4ea06b562697f3e1b1178e399e058edc63228264cca2040cf47b24fe9"},{"path":"label_retention_v1/QUALIFICATION_EXECUTION.json","bytes":582,"sha256":"161ff317d2b73b021a7c6a628c71b5d86029c255d9b5909f9f113ea2cb7e31d7"},{"path":"label_retention_v1/qualification.stdout.log","bytes":185,"sha256":"4ae872a5628f5ce5126891fb3021c6789e2178e4ad2ea84a894e3a4afef25436"},{"path":"label_retention_v1/qualification.stderr.log","bytes":0,"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},{"path":"label_retention_v1/evidence/QUALIFICATION.json","bytes":20518,"sha256":"cd3c675337f4f0f437fff18feaed4d516c07c6343827c75511ce6374263bf5ea"},{"path":"label_retention_v1/PROTOCOL_FROZEN.json","bytes":9737,"sha256":"a6226b3b8fa3036094586efbe627f1c886d27b6dc2ae1c3cd2391aba0cf9716d"},{"path":"label_retention_v1/README.md","bytes":4437,"sha256":"e4352498511fe45aaa2ba58a92fdaccc0c55bb278138ecce696a86265b33bf62"},{"path":"label_retention_v1/QUALIFICATION_SOURCE_RECOVERY.json","bytes":2801,"sha256":"de5cd9778ce911b7cf048824359676c53d95de606978754166d94c48a566c8b0"},{"path":"label_retention_v1/qualification_execution_wrapper.py","bytes":2905,"sha256":"4309fbb9a23041bbb78e918d895a8fc60bb5967ffe1c0747d099fb14cd27fbba"}],"python":{"version":[3,12,16],"url":"https://github.com/astral-sh/python-build-standalone/releases/download/20261211/cpython-3.12.16+20261211-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz","filename":"cpython-3.12.16+20261211-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz","sha256":"cd332a11067f6b347839bc5f88a350b0bc00437a1e1db7629d66e03a7d4fba56","maximum_bytes":67108864,"executable_sha256":"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff","bootstrap_reference_sha256":"0e83b35f1664044c03997d59d5e8c0853cc7b42f56de2378fcbf69b3828b35df"},"wheels":[{"package":"numpy","version":"2.3.5","filename":"numpy-2.3.5-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl","url":"https://files.pythonhosted.org/packages/b6/23/2a1b231b8ff672b4c450dac27164a8b2ca7d9b7144f9c02d2396518352eb/numpy-2.3.5-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl","bytes":16606086,"sha256":"0d8163f43acde9a73c2a33605353a4f1bc4798745a8b1d73183b28e5b435ae28","metadata_url":"https://pypi.org/pypi/numpy/2.3.5/json","metadata_sha256":"dc96580590c5f59a7c1486f46ec022d31340d8d6ae64870670d7e16d885f99fc"},{"package":"scipy","version":"1.17.0","filename":"scipy-1.17.0-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl","url":"https://files.pythonhosted.org/packages/d1/fe/66d73b76d378ba8cc2fe605920c0c75092e3a65ae746e1e767d9d020a75a/scipy-1.17.0-cp312-cp312-manylinux_2_27_x86_64.manylinux_2_28_x86_64.whl","bytes":35009148,"sha256":"9eeb9b5f5997f75507814ed9d298ab23f62cf79f5a3ef90031b1ee2506abdb5b","metadata_url":"https://pypi.org/pypi/scipy/1.17.0/json","metadata_sha256":"e9d4e502cfb342a03fc15022ce0f328b712b3c735e94614fbeb4638162eb1cc8"}],"scipy_core":{"path":"scipy/optimize/_highspy/_core.cpython-312-x86_64-linux-gnu.so","bytes":6344272,"sha256":"7661f5a0433c6ab11b6612393f2e8100c7e9e4a05baf724aa861ff051343eb5e"},"request":{"provider":"kaggle","account":"qiqian","accelerator":"cpu","request_id":"wsp31-label-repair-kaggle-20261214-5177-v1","router_wall_seconds":2400,"inner_science_deadline_seconds":1800,"science_child_hard_seconds":1880,"maximum_setup_seconds":400,"work_deadline_seconds":2280,"finalization_reserve_seconds":120,"science_cpu_count":1,"science_address_space_bytes":4294967296,"collect_max_bytes":134217728,"artifacts":["wsp31_label_public_evidence.zip","wsp31_label_private_evidence.zip","wsp31_label_attempt_receipt.json"],"internet":true,"explicit_private_input_manifest":true,"provider_or_account_fallback":false,"automatically_added_artifacts":["hepta-input-attestation.json"],"baseline_forward_calls":0,"maximum_candidate_forward_calls":2,"maximum_oracle_batch_calls":236,"maximum_highs_run_calls":4,"source_files_expected":67,"public_original_input_files_expected":14},"original_public_inputs":[{"bytes":1526,"path":"codex-rs/hepta-neuron/fixtures/hcsn_qvi/trained_raw.hcsnq","ref":"b49ecb2b7b88c95a855572b815bc514ac8413ca2","sha256":"143327a76405958b17ccf3ea6f7c3db50b5f4f9efca4c7f339104562a7b39299","url":"https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/b49ecb2b7b88c95a855572b815bc514ac8413ca2/codex-rs/hepta-neuron/fixtures/hcsn_qvi/trained_raw.hcsnq"},{"bytes":1526,"path":"codex-rs/hepta-neuron/fixtures/hcsn_qvi/trained_anchored_folded.hcsnq","ref":"b49ecb2b7b88c95a855572b815bc514ac8413ca2","sha256":"0ceae27ca0dab28d059612fc88d395475e543f349c71c4122eafb3f1204e3f26","url":"https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/b49ecb2b7b88c95a855572b815bc514ac8413ca2/codex-rs/hepta-neuron/fixtures/hcsn_qvi/trained_anchored_folded.hcsnq"},{"bytes":2307,"path":"codex-rs/hepta-neuron/fixtures/hcsn_qvi/TRAINED_EXPORT.json","ref":"b49ecb2b7b88c95a855572b815bc514ac8413ca2","sha256":"f8369fed1093c149e395cb858389fba0f4016a9bd27b04dac9422e1f9e177a71","url":"https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/b49ecb2b7b88c95a855572b815bc514ac8413ca2/codex-rs/hepta-neuron/fixtures/hcsn_qvi/TRAINED_EXPORT.json"},{"bytes":240715,"path":"codex-rs/hepta-neuron/fixtures/hcsn_qvi/development_inputs.bin","ref":"b49ecb2b7b88c95a855572b815bc514ac8413ca2","sha256":"ea7433fb6da645255eabed3b2ef3540fdb44fcc0e01ddad47335bb6cbd8430d6","url":"https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/b49ecb2b7b88c95a855572b815bc514ac8413ca2/codex-rs/hepta-neuron/fixtures/hcsn_qvi/development_inputs.bin"},{"bytes":59816,"path":"codex-rs/hepta-neuron/fixtures/hcsn_qvi/trained_raw.torch_logits.bin","ref":"b49ecb2b7b88c95a855572b815bc514ac8413ca2","sha256":"fd39bbf532769494bf90e38c403e59051c1e5b54415d508e361f314def079505","url":"https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/b49ecb2b7b88c95a855572b815bc514ac8413ca2/codex-rs/hepta-neuron/fixtures/hcsn_qvi/trained_raw.torch_logits.bin"},{"bytes":59816,"path":"codex-rs/hepta-neuron/fixtures/hcsn_qvi/trained_anchored_folded.torch_logits.bin","ref":"b49ecb2b7b88c95a855572b815bc514ac8413ca2","sha256":"8572e98e2d0d3eb1fa79b4421b91ac9fbd926018ee5b30cc78415d5621c352cc","url":"https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/b49ecb2b7b88c95a855572b815bc514ac8413ca2/codex-rs/hepta-neuron/fixtures/hcsn_qvi/trained_anchored_folded.torch_logits.bin"},{"bytes":2252,"path":"research/hcsn_continuous_boundary/audit/native_continuation/hcsn_qvi_native/model_format.py","ref":"c3a090dc05ece8a6c821cd9fc39fd489ec33d38b","sha256":"85ffa65a857a44df54cbc4b7705d47ece6b3d441fe8cd06e01ca53e4ad806d48","url":"https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/c3a090dc05ece8a6c821cd9fc39fd489ec33d38b/research/hcsn_continuous_boundary/audit/native_continuation/hcsn_qvi_native/model_format.py"},{"bytes":5695,"path":"research/hcsn_continuous_boundary/audit/native_continuation/hcsn_qvi_native/export_trained.py","ref":"c3a090dc05ece8a6c821cd9fc39fd489ec33d38b","sha256":"f231fba9c8280ca4c9b47d17922d5faaabfb85395d5bd92039ce032765eced25","url":"https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/c3a090dc05ece8a6c821cd9fc39fd489ec33d38b/research/hcsn_continuous_boundary/audit/native_continuation/hcsn_qvi_native/export_trained.py"},{"bytes":13825,"path":"research/hcsn_continuous_boundary/audit/native_continuation/hcsn_qvi_native/fixtures/numpy_oracle.py","ref":"c3a090dc05ece8a6c821cd9fc39fd489ec33d38b","sha256":"57dbe6a76220da09e29e55ca53a071c67cd9d25bff9e0ea447449e6475ede199","url":"https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/c3a090dc05ece8a6c821cd9fc39fd489ec33d38b/research/hcsn_continuous_boundary/audit/native_continuation/hcsn_qvi_native/fixtures/numpy_oracle.py"},{"bytes":3133,"path":"research/hcsn_continuous_boundary/audit/native_continuation/hcsn_qvi_native/SOURCE_IDENTITY.json","ref":"c3a090dc05ece8a6c821cd9fc39fd489ec33d38b","sha256":"76aafa9730722d51e517248bdaf2e1c3c71681a99bf91dcd4e5fb4960d552f0e","url":"https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/c3a090dc05ece8a6c821cd9fc39fd489ec33d38b/research/hcsn_continuous_boundary/audit/native_continuation/hcsn_qvi_native/SOURCE_IDENTITY.json"},{"bytes":53065,"path":"research/hcsn_continuous_boundary/experiments/primary_training/ARCHIVE_MANIFEST.json","ref":"c3a090dc05ece8a6c821cd9fc39fd489ec33d38b","sha256":"cd04d9c9cad9b5da97943c1d6fe4b7fcbba47df67d04b8ba4921d7675fa88c6e","url":"https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/c3a090dc05ece8a6c821cd9fc39fd489ec33d38b/research/hcsn_continuous_boundary/experiments/primary_training/ARCHIVE_MANIFEST.json"},{"bytes":22543,"path":"research/hcsn_continuous_boundary/experiments/primary_training/SUMMARY.json","ref":"c3a090dc05ece8a6c821cd9fc39fd489ec33d38b","sha256":"850cd1eb674a4fe50821f7046af79e07cf62eeda69b15ca884634236c1973492","url":"https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/c3a090dc05ece8a6c821cd9fc39fd489ec33d38b/research/hcsn_continuous_boundary/experiments/primary_training/SUMMARY.json"},{"bytes":287343,"path":"research/hcsn_continuous_boundary/experiments/primary_training/archives/training_seed271_initial.tar.gz","ref":"c3a090dc05ece8a6c821cd9fc39fd489ec33d38b","sha256":"1ab993099dd0be33c78316837a4edd29f5377957fa7f7ae4f188a9eae40f4fd6","url":"https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/c3a090dc05ece8a6c821cd9fc39fd489ec33d38b/research/hcsn_continuous_boundary/experiments/primary_training/archives/training_seed271_initial.tar.gz"},{"bytes":283778,"path":"research/hcsn_continuous_boundary/experiments/primary_training/archives/training_seed271_anchor_resume.tar.gz","ref":"c3a090dc05ece8a6c821cd9fc39fd489ec33d38b","sha256":"6c7d1f8c118305212db55db0c2a7e2e8665d8a2d0747cf47db4ca44a35d55499","url":"https://raw.githubusercontent.com/TrillionniumFoundation/hepta-private-ci/c3a090dc05ece8a6c821cd9fc39fd489ec33d38b/research/hcsn_continuous_boundary/experiments/primary_training/archives/training_seed271_anchor_resume.tar.gz"}],"retained_private_inputs":{"schema":"hepta-private-input-manifest-v1","manifest_sha256":"0c71649411dfc5dd559c49909e9bf6f1bc64860f05826796fe982b20674105f3","manifest_bytes":1575,"request_id":"wsp31-label-repair-kaggle-20261214-5177-v1","is_private":true,"license_name":"copyright-authors","total_bytes":2604915,"files":[{"name":"trained_raw__baseline.npz","bytes":1181417,"sha256":"3fd868a5c6cb366759f2f0dc1e64279f508585ad0a5f59b26c36958fc4f11a7b"},{"name":"trained_raw__selection.json","bytes":111561,"sha256":"c9b3c7335740bd0ebb04225ceaa2a95ef25c342daf875c2aa5746f951bb7dbc9"},{"name":"trained_anchored_folded__baseline.npz","bytes":1177444,"sha256":"99242d1911394e0116d07b5f091c4787b6eaf382fe2ee17b057a67b66ca3ce4c"},{"name":"trained_anchored_folded__selection.json","bytes":134493,"sha256":"986a00a3e230e8786ee87ba7d6036a6b3e364468527d8e22960e6820a4bff59c"}],"original_private_zip_sha256":"041d314ad555801ad300ea65815b9112cff8957d64f4b1bcb105a6ef12af0fbe","original_private_zip_bytes":2533292,"extraction_receipt_sha256":"4aeca8489878a9351774e48aca1863ed10dd1e0f1a54f65f5caf303db04f6d6a","attestation_name":"hepta-input-attestation.json","attestation_schema":"hepta-input-attestation-v1","environment_root":"HEPTA_PRIVATE_INPUT_ROOT","environment_attestation":"HEPTA_PRIVATE_INPUT_ATTESTATION","private_arrays_embedded_in_payload":false,"private_archive_transmitted":false,"old_test_transmitted":false,"private_baseline_recomputation":false},"no_plan_or_execute_performed_during_preparation":true,"source_science_qualification_is_reused":true,"source_science_qualification_h_run_calls":4,"source_science_qualification_sha256":"cd3c675337f4f0f437fff18feaed4d516c07c6343827c75511ce6374263bf5ea"}''')

PARENTS=('trained_raw','trained_anchored_folded')
PUBLIC_RUN_FILES={'RUN_STARTED.json','NUMERIC_PROFILE.json','INPUT_BINDING.json',
                  'RESULTS.json','FAILURE.json','MANIFEST.json','COMPLETE.json'}
PUBLIC_RUN_FILES.update('CASE_'+p+'.json' for p in PARENTS)
PUBLIC_RUN_FILES.update(p+'__'+s+'.json' for p in PARENTS for s in
                       ('BEFORE_LP','BEFORE_QP','BEFORE_CANDIDATE','DEADLINE_PARTIAL'))
PRIVATE_FILES={'INPUT_AUDIT.json','RUNTIME_PROFILE.json'}
PRIVATE_FILES.update(p+'__'+s for p in PARENTS for s in
    ('lp.json','lp_upper.json','qp.json',
     'candidate.hcsnq','actual_delta.json','qp_bound.json','candidate.npz'))
TRANSPORT_FILES={'SOURCE_BINDING.json','ORIGINAL_INPUT_BINDING.json','DEPENDENCY_BINDING.json',
 'PYTHON_VERSION.json','TRANSPORT_RECEIPT.json','LAUNCH_CONFIGURATION.json','PRIVATE_INPUT_BINDING.json',
 'python_version.stdout.log','python_version.stderr.log',
 'dependency_install.stdout.log','dependency_install.stderr.log',
 'science.stdout.log','science.stderr.log'}
GUARD = (
 "import os,resource,sys;"
 "os.sched_setaffinity(0,{int(sys.argv[1])});"
 "resource.setrlimit(resource.RLIMIT_AS,(int(sys.argv[2]),int(sys.argv[2])));"
 "os.execv(sys.argv[3],sys.argv[3:])"
)


class TransportDeadline(RuntimeError):
    pass


def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def need(ok,message):
    if not ok:raise ValueError(message)


def save(path,value):
    with path.open('x') as stream:
        json.dump(value,stream,indent=2,sort_keys=True,allow_nan=False);stream.write('\n')


def identity(path):
    data=path.read_bytes()
    return dict(bytes=len(data),sha256=sha(data))


def safe_relative(name):
    value=PurePosixPath(name)
    need(bool(name) and not value.is_absolute() and '..' not in value.parts,'Unsafe relative path')
    return Path(*value.parts)


def fetch_one(item,destination,deadline):
    remaining=deadline-time.monotonic()
    need(remaining>0,'Setup time exhausted before download')
    need(item['url'].startswith('https://'),'Only public HTTPS inputs are allowed')
    bound=item.get('bytes',item.get('maximum_bytes'))
    need(type(bound) is int and 0<=bound<=67108864,'Download byte bound invalid')
    destination.parent.mkdir(parents=True,exist_ok=True)
    request=urllib.request.Request(item['url'],headers={'User-Agent':'Hepta-WSP31-frozen-public-fetch/1'})
    digest=hashlib.sha256();size=0
    with urllib.request.urlopen(request,timeout=min(30.,remaining)) as response, destination.open('xb') as stream:
        need(response.status==200,'Non-200 anonymous public fetch')
        while True:
            need(time.monotonic()<deadline,'Setup time exhausted during download')
            block=response.read(1048576)
            if not block:break
            size+=len(block);need(size<=bound,'Download exceeded declared size')
            stream.write(block);digest.update(block)
    need(digest.hexdigest()==item['sha256'],'Downloaded SHA256 differs')
    if 'bytes' in item:need(size==item['bytes'],'Downloaded byte count differs')
    return dict(path=item.get('path',item.get('filename')),url=item['url'],bytes=size,
                sha256=digest.hexdigest(),authorization_headers_used=False)


def fetch_many(items,root,deadline):
    names=[item['path'] for item in items];need(len(names)==len(set(names)),'Duplicate fetch path')
    results=[]
    with ThreadPoolExecutor(max_workers=4) as executor:
        futures=[executor.submit(fetch_one,item,root/safe_relative(item['path']),deadline) for item in items]
        try:
            for future in as_completed(futures):results.append(future.result())
        except BaseException:
            for future in futures:future.cancel()
            raise
    return sorted(results,key=lambda x:x['path'])


def stop_group(process,record):
    if process.poll() is not None:return
    record['termination_requested']=True
    record['forced_kill']=True
    record['termination_signal']='SIGKILL'
    try:os.killpg(process.pid,signal.SIGKILL)
    except ProcessLookupError:pass
    process.wait(timeout=5)


def run_child(interpreter,args,environment,evidence,label,timeout,cpu,receipt):
    need(timeout>0,'No child time budget remains')
    command=[str(interpreter),'-I','-B','-c',GUARD,str(cpu),
             str(CONFIG['request']['science_address_space_bytes']),str(interpreter)]+list(args)
    record=dict(label=label,started_utc=utc(),hard_timeout_seconds=timeout,
                cpu_affinity=[cpu],address_space_limit_bytes=CONFIG['request']['science_address_space_bytes'],
                termination_requested=False,forced_kill=False)
    receipt['subprocesses'].append(record)
    started=time.monotonic();process=None
    with (evidence/(label+'.stdout.log')).open('xb') as stdout, (evidence/(label+'.stderr.log')).open('xb') as stderr:
        try:
            process=subprocess.Popen(command,env=environment,stdout=stdout,stderr=stderr,start_new_session=True)
            if label=='science':receipt['scientific_child_started']=True
            try:record['returncode']=process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                record['hard_timeout']=True
                raise TransportDeadline(label+' exceeded its declared child deadline')
        finally:
            if process is not None:
                stop_group(process,record);record['returncode']=process.returncode
            record['elapsed_wall_seconds']=time.monotonic()-started
            record['completed_utc']=utc()
    return record['returncode']


def retained_files(directory,allowed,prefix,violations):
    retained=[]
    if not directory.exists():return retained
    if directory.is_symlink() or not directory.is_dir():
        violations.append(dict(scope=prefix,path='.',reason='output_root_not_regular_directory'));return retained
    for path in sorted(directory.rglob('*')):
        if path.is_dir() and not path.is_symlink():continue
        name=path.relative_to(directory).as_posix()
        if path.is_symlink() or not path.is_file() or name not in allowed:
            violations.append(dict(scope=prefix,path=name,reason='not_allowlisted_regular_file'));continue
        need(path.stat().st_size<=67108864,'Individual evidence file exceeds 64 MiB')
        retained.append((path,prefix+name))
    return retained


def write_zip(destination,entries,manifest):
    need(not destination.exists() and not destination.is_symlink(),'Create-only artifact already exists')
    with zipfile.ZipFile(destination,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=1) as archive:
        for path,name in entries:archive.write(path,name)
        archive.writestr('ARTIFACT_MANIFEST.json',json.dumps(manifest,indent=2,sort_keys=True)+'\n')


def atomic_update(path,value):
    need(not path.is_symlink(),'Receipt destination is a symlink')
    staging=path.with_name(path.name+'.next')
    save(staging,value)
    os.replace(staging,path)


def publish_zip(destination,entries,manifest,maximum_bytes):
    staging=destination.with_name(destination.name+'.prepared')
    write_zip(staging,entries,manifest)
    need(staging.stat().st_size<=maximum_bytes,'Prepared archive exceeds its byte limit')
    os.replace(staging,destination)


def finalize(evidence,private,public_artifact,private_artifact,receipt_artifact,receipt,started):
    errors=[]
    receipt['elapsed_wall_seconds']=time.monotonic()-started;receipt['utc_completed']=utc()
    receipt['attempt_directory_retained']=True
    receipt['temporary_directory_automatic_cleanup']=False
    # Preserve a minimal durable outcome before any potentially failing packaging.
    try:atomic_update(receipt_artifact,receipt)
    except Exception as error:errors.append(dict(stage='initial_receipt',type=type(error).__name__,message=str(error)))
    violations=[];private_entries=[]
    try:
        private_entries=retained_files(private,PRIVATE_FILES,'private_run/',violations)
        need(sum(p.stat().st_size for p,n in private_entries)<=268435456,'Private evidence exceeds 256 MiB')
        manifest=dict(schema='wsp31-label-private-artifact-manifest-v1',
            files=[dict(name=n,**identity(p)) for p,n in private_entries],
            incomplete_possible=receipt['scientific_status']!='FIXED_CASES_OBSERVED',
            contains_private_parameters_and_per_sample_scores=True)
        publish_zip(private_artifact,private_entries,manifest,100663296)
        receipt['private_artifact']=dict(name=private_artifact.name,**identity(private_artifact))
    except Exception as error:
        errors.append(dict(stage='private_packaging',type=type(error).__name__,message=str(error)))
    public_entries=[]
    try:
        public_entries=retained_files(evidence,TRANSPORT_FILES,'',violations)
        violations=[v for v in violations if not v['path'].startswith('run/')]
        public_entries+=retained_files(evidence/'run',PUBLIC_RUN_FILES,'run/',violations)
    except Exception as error:
        errors.append(dict(stage='public_inventory',type=type(error).__name__,message=str(error)))
    receipt['output_boundary_violations']=violations
    receipt['packaging_errors']=errors
    if violations or errors:receipt['scientific_status']='EVIDENCE_PACKAGING_FAILED_OR_BOUNDARY_VIOLATION'
    try:
        save(evidence/'TRANSPORT_RECEIPT.json',receipt)
        public_entries.append((evidence/'TRANSPORT_RECEIPT.json','TRANSPORT_RECEIPT.json'))
        manifest=dict(schema='wsp31-label-public-artifact-manifest-v1',
            files=[dict(name=n,**identity(p)) for p,n in public_entries],
            parameter_arrays_included=False)
        publish_zip(public_artifact,public_entries,manifest,16777216)
    except Exception as error:
        errors.append(dict(stage='public_packaging',type=type(error).__name__,message=str(error)))
        receipt['scientific_status']='EVIDENCE_PACKAGING_FAILED_OR_BOUNDARY_VIOLATION'
    receipt['packaging_errors']=errors
    try:atomic_update(receipt_artifact,receipt)
    except Exception as error:errors.append(dict(stage='final_receipt',type=type(error).__name__,message=str(error)))
    artifacts=[]
    for path in (public_artifact,private_artifact,receipt_artifact):
        try:artifacts.append(dict(name=path.name,**identity(path)))
        except Exception as error:errors.append(dict(stage='artifact_identity',name=path.name,type=type(error).__name__))
    print(json.dumps(dict(transport_status='ARTIFACTS_CREATED' if not errors else 'EVIDENCE_RETAINED_WITH_PACKAGING_ERRORS',
        scientific_status=receipt['scientific_status'],scientific_child_started=receipt['scientific_child_started'],
        attempt_directory_retained=True,artifacts=artifacts,packaging_errors=errors),sort_keys=True),flush=True)



def checked_regular_bytes(path, maximum):
    need(path.is_absolute() and path.resolve(strict=True)==path, 'Private path is not canonical')
    descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(descriptor,'rb') as stream:
        before=os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode),'Private input is not a regular file')
        need(0<=before.st_size<=maximum,'Private input byte bound differs')
        body=stream.read(maximum+1)
        after=os.fstat(stream.fileno())
        need(len(body)<=maximum and all(getattr(before,k)==getattr(after,k) for k in
            ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')), 'Private input changed while reading')
    return body


def private_directory_fd(path):
    need(path.is_absolute(),'Private directory must be absolute')
    descriptor=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for component in path.parts[1:]:
            following=os.open(component,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=descriptor)
            os.close(descriptor);descriptor=following
        return descriptor
    except BaseException:
        os.close(descriptor);raise


def validate_private_mount(cwd):
    declared=CONFIG['retained_private_inputs']
    raw_root=os.environ.get(declared['environment_root'],'')
    raw_attestation=os.environ.get(declared['environment_attestation'],'')
    need(bool(raw_root) and bool(raw_attestation),'Formal private-input guard environment is absent')
    root=Path(raw_root);attestation=Path(raw_attestation)
    need(attestation==cwd/declared['attestation_name'],'Unexpected private-input attestation path')
    raw=checked_regular_bytes(attestation,32768)
    statement=json.loads(raw)
    expected_keys={'schema','request_id','intent_sha256','manifest_sha256','dataset_ref','files',
                   'all_file_bytes_verified','before_task_execution'}
    need(isinstance(statement,dict) and set(statement)==expected_keys,'Private-input attestation schema differs')
    need(statement['schema']==declared['attestation_schema'] and
         statement['request_id']==CONFIG['request']['request_id'] and
         statement['manifest_sha256']==declared['manifest_sha256'],
         'Private-input attestation request or manifest differs')
    need(isinstance(statement['intent_sha256'],str) and
         re.fullmatch('[0-9a-f]{64}',statement['intent_sha256']) is not None,'Invalid attested intent digest')
    need(statement['all_file_bytes_verified'] is True and statement['before_task_execution'] is True,
         'Private-input attestation did not certify prior verification')
    need(statement['files']==declared['files'],'Attested private-input identities differ')
    reference=statement['dataset_ref']
    need(isinstance(reference,str) and
         re.fullmatch('[A-Za-z0-9_-]+/hepta-input-[0-9a-f]{24}',reference) is not None,
         'Unexpected task-owned private dataset reference')
    owner,slug=reference.split('/')
    allowed=(Path('/kaggle/input')/slug,Path('/kaggle/input')/owner/slug,
             Path('/kaggle/input/datasets')/owner/slug)
    roots=[]
    try:
        for candidate in allowed:
            try:fd=private_directory_fd(candidate)
            except FileNotFoundError:continue
            roots.append((candidate,fd))
        need(len(roots)==1 and roots[0][0]==root,'Private mount is missing, ambiguous, or unbound')
        root_fd=roots[0][1]
        need(root.resolve(strict=True)==root,'Private mount resolves through a symlink')
        need(sorted(os.listdir(root_fd))==sorted(x['name'] for x in declared['files']),
             'Mounted dataset has an extra or missing private input')
        files=[]
        for entry in declared['files']:
            descriptor=os.open(entry['name'],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=root_fd)
            with os.fdopen(descriptor,'rb') as stream:
                before=os.fstat(stream.fileno())
                need(stat.S_ISREG(before.st_mode) and before.st_size==entry['bytes'],
                     'Mounted private file kind or size differs')
                body=stream.read(entry['bytes']+1)
                after=os.fstat(stream.fileno())
                need(all(getattr(before,k)==getattr(after,k) for k in
                     ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')),
                     'Mounted private file changed during verification')
            need(len(body)==entry['bytes'] and sha(body)==entry['sha256'],'Mounted private file digest differs')
            files.append(dict(name=entry['name'],bytes=len(body),sha256=sha(body)))
    finally:
        for candidate,descriptor in roots:os.close(descriptor)
    need(sum(x['bytes'] for x in files)==2604915,'Mounted private-input total differs')
    binding=dict(schema='wsp31-label-mounted-private-binding-v1',request_id=statement['request_id'],
        manifest_sha256=statement['manifest_sha256'],intent_sha256=statement['intent_sha256'],
        dataset_ref=reference,attestation=dict(name=attestation.name,bytes=len(raw),sha256=sha(raw)),
        files=files,total_bytes=sum(x['bytes'] for x in files),exactly_four_files=True,
        private_arrays_deserialized_during_transport=0,formal_guard_attestation_verified=True,
        intent_binding_also_requires_router_plan_and_collection=True,
        private_archive_transmitted=False,old_test_transmitted=False)
    return root,binding


def main():
    os.umask(0o077)
    started=time.monotonic();setup_deadline=started+CONFIG['request']['maximum_setup_seconds']
    work_deadline=started+CONFIG['request']['work_deadline_seconds']
    cwd=Path.cwd().resolve()
    public_artifact=cwd/CONFIG['request']['artifacts'][0]
    private_artifact=cwd/CONFIG['request']['artifacts'][1]
    receipt_artifact=cwd/CONFIG['request']['artifacts'][2]
    for path in (public_artifact,private_artifact,receipt_artifact):
        need(not path.exists() and not path.is_symlink(),'Artifact path already exists')
    need(platform.system()=='Linux' and platform.machine()=='x86_64','Pinned runtime requires Linux x86_64')
    libc_name,libc_version=platform.libc_ver()
    need(libc_name=='glibc' and tuple(map(int,libc_version.split('.')[:2]))>=(2,28),
         'Pinned manylinux wheels require glibc >=2.28')
    original_affinity=set(os.sched_getaffinity(0));need(bool(original_affinity),'No usable CPU affinity')
    cpu=min(original_affinity);os.sched_setaffinity(0,{cpu})
    def deadline(signum,frame):
        raise TransportDeadline('Declared transport phase deadline reached')
    previous_handler=signal.signal(signal.SIGALRM,deadline)
    signal.setitimer(signal.ITIMER_REAL,CONFIG['request']['maximum_setup_seconds'])
    attempt=cwd/'wsp31_label_attempt_v1'
    attempt.mkdir(mode=0o700,exist_ok=False)
    receipt_artifact=cwd/CONFIG['request']['artifacts'][2]
    temporary=tempfile.mkdtemp(prefix='wsp31_label_source_setup_',dir='/tmp')
    root=Path(temporary);code=root/'source';code.mkdir()
    inputs=root/'source_cache';inputs.mkdir()
    evidence=attempt/'public_evidence';evidence.mkdir()
    private=attempt/'private_run'
    receipt=dict(schema='wsp31-label-frozen-kaggle-private-input-transport-v1',utc_started=utc(),
        request_id=CONFIG['request']['request_id'],source_commit=CONFIG['source_commit'],
        protocol_sha256=CONFIG['scientific_protocol_sha256'],payload_sha256=sha(Path(__file__).read_bytes()),
        scientific_protocol_unchanged=True,source_files_expected=67,original_input_files_expected=14,
        public_original_input_files=14,private_retained_input_files=4,private_retained_input_bytes=2604915,
        private_old_archive_transmitted=False,original_wsp31_private_zip_transmitted=False,
        explicit_private_input_manifest=True,private_input_manifest_sha256=CONFIG['retained_private_inputs']['manifest_sha256'],
        automatically_added_artifact='hepta-input-attestation.json',credentials_in_payload=False,
        provider_or_account_fallback=False,automatic_science_retry=False,
        inner_science_deadline_seconds=1800,science_child_hard_seconds=1880,
        outer_router_wall_seconds=2400,maximum_setup_seconds=400,
        work_deadline_seconds=2280,finalization_reserve_seconds=120,
        cpu_affinity=[cpu],science_address_space_limit_bytes=4294967296,
        scientific_child_started=False,scientific_status='NOT_STARTED',
        subprocesses=[],stage='source_fetch')
    try:
        save(receipt_artifact,dict(receipt,attempt_claimed=True,launch_attempted=False))
        placeholder=dict(schema='wsp31-label-attempt-placeholder-v1',status='NONFINAL_PLACEHOLDER_READ_ATTEMPT_RECEIPT',
            request_id=CONFIG['request']['request_id'],evidence_retained_in=attempt.name)
        for destination in (public_artifact,private_artifact):write_zip(destination,[],placeholder)
        save(evidence/'LAUNCH_CONFIGURATION.json',CONFIG)
        receipt['stage']='formal_private_input_guard_verification'
        retained_root,private_binding=validate_private_mount(cwd)
        save(evidence/'PRIVATE_INPUT_BINDING.json',private_binding)
        receipt['private_input_attestation']=private_binding['attestation']
        receipt['stage']='source_fetch'
        prefix=('https://raw.githubusercontent.com/'+CONFIG['source_repository']+'/'+
                CONFIG['source_commit']+'/'+CONFIG['source_git_prefix']+'/')
        source_items=[dict(item,url=prefix+item['path']) for item in CONFIG['source_files']]
        need(len(source_items)==67,'Source allowlist count differs')
        binding=fetch_many(source_items,code,setup_deadline)
        save(evidence/'SOURCE_BINDING.json',dict(source_commit=CONFIG['source_commit'],files=binding))
        label_code=code/'label_retention_v1'
        protocol_bytes=(label_code/'PROTOCOL_FROZEN.json').read_bytes()
        need(sha(protocol_bytes)==CONFIG['scientific_protocol_sha256'],'Scientific protocol differs')
        protocol=json.loads(protocol_bytes)
        prior_bytes=(code/'PROTOCOL_FROZEN.json').read_bytes()
        need(sha(prior_bytes)==CONFIG['upstream_scientific_protocol_sha256']
             ==protocol['prior_protocol_sha256'],'Prior protocol identity differs')
        prior=json.loads(prior_bytes)
        need(prior['public_original_source_bindings']==CONFIG['original_public_inputs'],
             'Original public input bindings differ')
        need(protocol['inner_deadline_seconds']==1800 and protocol['maximum_original_oracle_batch_calls']==236
             and protocol['maximum_full_baselines']==0 and protocol['maximum_highs_run_calls']==4
             and protocol['maximum_conditional_full_candidates']==2
             and protocol['maximum_backpropagation_calls']==0 and protocol['maximum_test_examples']==0,
             'Scientific budget differs')
        need(protocol['retained_private_archive_sha256']==CONFIG['retained_private_inputs']['original_private_zip_sha256'],
             'Original retained archive binding differs')
        expected=[protocol['retained_inputs'][p][k] for p in protocol['parents'] for k in ('baseline','selection')]
        need(expected==CONFIG['retained_private_inputs']['files'],'Frozen retained-input identities differ')
        for current,base in ((protocol,label_code),(prior,code)):
            for group in ('source_sha256','qualification_evidence_sha256'):
                for name,digest in current[group].items():
                    need(sha((base/safe_relative(name)).read_bytes())==digest,'Scientific source/evidence differs')
        for name,digest in protocol['upstream_sha256'].items():
            need(sha((code/safe_relative(name)).read_bytes())==digest,'Upstream source binding differs')
        receipt['stage']='original_public_inputs_fetch'
        need(len(CONFIG['original_public_inputs'])==14,'Original public input count differs')
        binding=fetch_many(CONFIG['original_public_inputs'],inputs,setup_deadline)
        save(evidence/'ORIGINAL_INPUT_BINDING.json',dict(files=binding,private_archive_required=False,
            model_arrays_deserialized_during_fetch=0,official_test_arrays_read=0))
        receipt['stage']='pinned_python_and_wheels'
        distribution=CONFIG['python']
        pyarchive=root/distribution['filename']
        python_binding=fetch_one(distribution,pyarchive,setup_deadline)
        install=root/'python_install';install.mkdir()
        with tarfile.open(pyarchive,'r:gz') as archive:archive.extractall(install,filter='data')
        interpreter=install/'python/bin/python3.12'
        need(sha(interpreter.read_bytes())==distribution['executable_sha256'],'Python ELF hash differs')
        environment=dict(os.environ);environment.pop('PYTHONHOME',None);environment.pop('PYTHONPATH',None)
        environment['PYTHONNOUSERSITE']='1';environment['PYTHONDONTWRITEBYTECODE']='1'
        for name in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS'):environment[name]='1'
        check="import json,sys;print(json.dumps({'version':list(sys.version_info[:3]),'full':sys.version}))"
        code_status=run_child(interpreter,['-I','-B','-c',check],environment,evidence,'python_version',
            min(30.,setup_deadline-time.monotonic()),cpu,receipt)
        need(code_status==0,'Pinned Python version probe failed')
        version=json.loads((evidence/'python_version.stdout.log').read_bytes())
        need(version['version']==distribution['version'],'Python version differs')
        save(evidence/'PYTHON_VERSION.json',dict(version,executable_sha256=distribution['executable_sha256']))
        wheel_root=root/'wheels';wheel_root.mkdir()
        wheels=[dict(item,path=item['filename']) for item in CONFIG['wheels']]
        wheel_binding=fetch_many(wheels,wheel_root,setup_deadline)
        deps=root/'deps'
        arguments=['-I','-B','-m','pip','install','--disable-pip-version-check','--no-cache-dir',
            '--no-index','--no-deps','--no-compile','--target',str(deps)]
        arguments += [str(wheel_root/item['filename']) for item in CONFIG['wheels']]
        code_status=run_child(interpreter,arguments,environment,evidence,'dependency_install',
            min(120.,setup_deadline-time.monotonic()),cpu,receipt)
        need(code_status==0,'Pinned offline wheel installation failed')
        core=deps/safe_relative(CONFIG['scipy_core']['path'])
        need(identity(core)=={k:CONFIG['scipy_core'][k] for k in ('bytes','sha256')},
             'Installed HiGHS extension differs from qualified ELF')
        save(evidence/'DEPENDENCY_BINDING.json',dict(python=python_binding,wheels=wheel_binding,
            scipy_core=identity(core),pip_index_network_used=False))
        receipt['setup_elapsed_seconds']=time.monotonic()-started
        need(time.monotonic()<=setup_deadline,'Setup exceeded 400 seconds; science will not start')
        need(work_deadline-time.monotonic()>=1880.,'Full declared child time is unavailable')
        signal.setitimer(signal.ITIMER_REAL,work_deadline-time.monotonic())
        environment['PYTHONPATH']=str(deps)
        arguments=['-B',str(label_code/'run_label_repair.py'),'--source-cache',str(inputs),
            '--retained-inputs',str(retained_root),
            '--protocol-sha256',CONFIG['scientific_protocol_sha256'],
            '--output',str(evidence/'run'),'--private-output',str(private)]
        receipt['stage']='single_frozen_scientific_invocation'
        receipt['scientific_status']='STARTED_INCOMPLETE'
        receipt['launch_attempted']=True
        atomic_update(receipt_artifact,receipt)
        code_status=run_child(interpreter,arguments,environment,evidence,'science',1880.,cpu,receipt)
        receipt['scientific_child_returncode']=code_status
        result_path=evidence/'run/RESULTS.json'
        complete_path=evidence/'run/COMPLETE.json'
        if result_path.is_file() and complete_path.is_file():
            result=json.loads(result_path.read_bytes());complete=json.loads(complete_path.read_bytes())
            need(result['protocol_sha256']==CONFIG['scientific_protocol_sha256'],'Result protocol differs')
            need(complete['results_sha256']==sha(result_path.read_bytes()),'Completion result digest differs')
            receipt['scientific_status']=result['status']
            receipt['accepted_cases']=result['accepted_cases']
            receipt['scientific_budget']=result['budget']
            receipt['actual_highs_run_calls']=result['actual_highs_run_calls']
            receipt['actual_new_baseline_forward_calls']=result['actual_new_baseline_forward_calls']
            need(result['actual_new_baseline_forward_calls']==0,'Unexpected scientific baseline recomputation')
            receipt['controller_completion_is_candidate_acceptance']=False
        else:receipt['scientific_status']='INCOMPLETE_MISSING_RESULT_OR_COMPLETION'
        receipt['stage']='science_finished'
    except BaseException as error:
        receipt['error']=dict(type=type(error).__name__,message=str(error),traceback=traceback.format_exc())
        receipt['scientific_status']=('INCOMPLETE_AFTER_CHILD_START' if receipt['scientific_child_started']
                                       else 'NOT_STARTED_PREPARATION_FAILED')
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)
        try:
            finalize(evidence,private,public_artifact,private_artifact,receipt_artifact,receipt,started)
        finally:
            signal.signal(signal.SIGALRM,previous_handler)
            os.sched_setaffinity(0,original_affinity)


if __name__=='__main__':
    main()
