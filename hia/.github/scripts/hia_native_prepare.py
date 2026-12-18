"""Schedule unchanged native qualification work after the original cold owner.

The workflow inverse below supplies historical admission inputs only. It does
not qualify this launcher or the current workflows: their controls and actual
CI execution are separate evidence. No frozen reader, deadline or assertion is
replaced. Scheduling logs live outside the native build's sealed inventory.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time


SELF = ".github/scripts/hia_native_prepare.py"
MAP = ".github/scripts/hia_native_prepare_projection.json"
PRODUCT_MAP = ".github/scripts/hia_runtime_product_source_relation.json"
PRODUCT_MAP_PIN = {"bytes": 5936, "sha256": "2b2976f8432aa2decaecf689c88102b8c7662da1510695cb4daf244447c1734f",
                   "git_blob": "673eb83b014825cd818c06dd900974c3c1a8fe57"}
HELPER_PRODUCT_MAP = ".github/scripts/hia_runtime_helper_source_relation.json"
HELPER_PRODUCT_MAP_PIN = {'bytes': 7546, 'sha256': '6d0a611d4a43b20762509f9c68654d7342d6c81cd99dbbff258193517733ce17', 'git_blob': 'a0b04e5036de3061498d6b2a7504e903173b983b'}
AUDIT_PRODUCT_MAP = ".github/scripts/hia_runtime_audit_source_relation.json"
AUDIT_PRODUCT_COMMIT = "75564edd0b690242cc4cf821e8f8eef2526b9155"
AUDIT_PRODUCT_MAP_PIN = {"bytes": 11999, "sha256": "a46644fc4fcf697998e451e179f12e243683cae53102c165cb9c2ba5644fa497",
                         "git_blob": "74dadab7f9a54b181b8328533820cd28aceb47b0"}
CLOSURE_PRODUCT_MAP = ".github/scripts/hia_runtime_closure_source_relation.json"
CLOSURE_PRODUCT_COMMIT = "1bd43bd11129bcecc7f1e8e7c62a470b39793877"
CLOSURE_PRODUCT_MAP_PIN = {"bytes": 27020, "sha256": "0f6c59b69d79211698af8554037cd0ed935409d58400f2674bb8bc1d65a96329",
                           "git_blob": "a64dc6f59c4cbeb9cd2f231a38cff62541a703dd"}
CATALOG = "src/mcp/hia_tool_catalog.json"
CATALOG_REFERENCE = "tests/fixtures/hia_protocol_reference_catalog_d022649.json"
CATALOG_CURRENT_PIN = {"bytes": 233965, "sha256": "bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26",
                       "git_blob": "9e9df0c266e0d7d5e2c16ad30938b4eb55cbffe5", "mode": 0o644}
CATALOG_REFERENCE_PIN = {"bytes": 233965, "sha256": "b6b8054ce46ae9ceac260e99a3d1beaf5d6c9343bc4c6e5d96281eedd3c3edfd",
                         "git_blob": "2cb355307a6a8fcd0b95bf3f42147ae5a9be5857", "mode": 0o644}
CATALOG_TESTS = "src/mcp/hia_contract_tests.rs"
CATALOG_TESTS_REFERENCE = "tests/fixtures/hia_contract_tests_reference_491884.rs"
CATALOG_TESTS_CURRENT_PIN = {"bytes": 11847, "sha256": "88dd6477e6f2b86180781596aa73fb3723959888e6c24c49de0e20e9ca17025b",
                             "git_blob": "ae26f785a84587a9f6e5b1303ead438e7b068c12", "mode": 0o644}
CATALOG_TESTS_REFERENCE_PIN = {"bytes": 10387, "sha256": "0b20969043674adef9aabfb7c32de9b50a3ff37b9548379724eeb5aaad517bbc",
                               "git_blob": "32c0f791934f6f38bf6b76e541b9e94706c36000", "mode": 0o644}
CATALOG_PROFILE_MAP = ".github/scripts/hia_runtime_closure_catalog_relation.json"
CATALOG_PROFILE_MAP_PIN = {"bytes": 19759, "sha256": "aa7439cec83f831681e3f79cb700e9f3d17be854a8517ecfb01298aa8ba673d5",
                           "git_blob": "8d088aeee94822ae955728b6c6f5d65267e36307"}
NATIVE_BINDING = "native/runtime_mcp_sources.json"
NATIVE_BINDING_CURRENT_PIN = {"bytes": 327818, "sha256": "15e70039a539089dcce04b6b4ffe84a2ba9d53d450c435b1ba88ed5cc88f4ebc",
                              "git_blob": "b59972c01f1aaf30588fad983341af207c827eba"}
NATIVE_BINDING_PRIOR_PIN = {"bytes": 324359, "sha256": "a890e50040e5101278cae6323cff43bb76f8a1d297459c5d3affb0efaa54745b",
                            "git_blob": "47a5501f4bae5acc410e97e67e6735a918f85a95"}
NATIVE_PUBLIC_PRIOR_ROOT = "authoring/public_hia_worker_v1/public_base/"
NATIVE_PUBLIC_BINDING = 'native/runtime_mcp_sources.json'
NATIVE_PUBLIC_BINDING_PIN = {'bytes': 381123, 'sha256': '0ecd84b9f842bdb366a1f03854f484655ee32ae5603ada74e0926112a863b832', 'git_blob': '5eebcb4a73b392f72403c8fbb730a4e96af570a2'}
NATIVE_PUBLIC_HELPER = 'scripts/hia_native_public_source.py'
NATIVE_PUBLIC_HELPER_PIN = {'bytes': 17598, 'sha256': 'e01a4b12c0c525932257b0e658d92efa3363c524a3dc721b203333cc27cfd3c5', 'git_blob': '164795031e67d06a97e82ca50f80132df4628096'}
NATIVE_PUBLIC_MAP = '.github/scripts/hia_runtime_public_source_relation.json'
NATIVE_PUBLIC_MAP_PIN = {'bytes': 103309, 'sha256': 'fb1791459187e1ef200a4cfc4182c0334c078093b682f026f170a126aa0b2b3b', 'git_blob': '7b79a9bafa9c47085ef1c3df8a2f5da543739e78'}
# Each public graph is admitted only with its own complete reader/map tuple.
# The frozen preceding graph remains accepted; independently mixing otherwise
# reviewed members never supplies a historical admission input.
NATIVE_PUBLIC_PROFILES = {
    "public-current-service-source-a205-v12": {
        "binding": {
            "bytes": 753219,
            "sha256": "68797faf6e9e8070254237a05a82a54c9c9a08e7924abef338b35a148e767b16",
            "git_blob": "621a51c2bc7e564b29f2f6f9c1482988f6de8b45"
        },
        "map": {
            "bytes": 1062750,
            "sha256": "7b9059dc8dc973f01f9e2f486928ec13f4205a20bdb9cf9b42d46d342f0b0b18",
            "git_blob": "7c2a075671b55f8fbfac2dd6889306b0f104d563"
        },
        "helper": {
            "bytes": 21520,
            "sha256": "9950fd91c49b5c49bfbcd9b66341a39054db281862d36b9e8971a73a3067b097",
            "git_blob": "e591f6d694eba45d4eece6dd62236e4551132702"
        }
    },
    "public-current-service-source-a205-v11": {
        "binding": {
            "bytes": 741684,
            "sha256": "467fbdf2fb2c62068abdaaa9c6ccef18a9f97e5b91b83033dec3b1001c0dea7c",
            "git_blob": "29968ebafaa6fa5352a14897f701e6198cbc9af3"
        },
        "map": {
            "bytes": 1046276,
            "sha256": "5d69ff1704c9c772fc4585c8cd5f120d7c0643c7fb8e52824a89a674fb28f09c",
            "git_blob": "40c1e5dd021bd9604d19c68542092874c357bc5f"
        },
        "helper": {
            "bytes": 21520,
            "sha256": "0b6b9bb50b3b9593c402e7e1b28bb54354f5c0102e2574fcefcf957779603504",
            "git_blob": "30a10fb960049d1c679b3e155348c26cfb221877"
        }
    },
    "public-current-service-source-a205-v10": {
        "binding": {
            "bytes": 732750,
            "sha256": "63e2343c43151e1473b515fdabd29b66e36d53db305cfba08aeaeec8587d185c",
            "git_blob": "61c2023a633fc70b1285f21a37b5888c590712be"
        },
        "map": {
            "bytes": 1033535,
            "sha256": "012e6c8652e83169fff570282d62dcdde8a244bd53b8716002d743d60da71916",
            "git_blob": "6732df108895e2f39aead6a619af3ffd9f54402b"
        },
        "helper": {
            "bytes": 21520,
            "sha256": "d508dbc604b5077ee16ccecfc4e5f5d1ffc0f6bb7e342f082523c1166ec52707",
            "git_blob": "c3050b1e53d1b1563b39ac41342f22c7ae617418"
        }
    },
    "public-current-service-source-a205-v9": {
        "binding": {
            "bytes": 726513,
            "sha256": "4d3a366ba01b0d030822587eef6c246abcc088192b3b0d873952bf7b12b4ba24",
            "git_blob": "903a4fb0ab35f365bbe8eb2885fafdd8a8dd68f9"
        },
        "map": {
            "bytes": 1024546,
            "sha256": "ad55f0663462ce3b182390055f7e1d2206b4a1c024bf057b4566a85c509b5af7",
            "git_blob": "f65c42e846a63db5ad560ce0251a2a2f04ddbc66"
        },
        "helper": {
            "bytes": 21520,
            "sha256": "b8243788f561761dfa635911c4a6fca5f13cc175c36c0d69d87d4d036d9e0ad7",
            "git_blob": "53d785731289a3764b96958fc8fa80ab7e77bb58"
        }
    },
    "public-current-service-source-a205-v8": {
        "binding": {
            "bytes": 722497,
            "sha256": "382f6bf1ba4d3fa710195f1e73e0ff253b6ae11b43c56f08cdaec8990a058b54",
            "git_blob": "1e39455597ee37fd6dcb739a73f575a94d22de45"
        },
        "map": {
            "bytes": 1018829,
            "sha256": "65871f8ca6f8ae36b44ff576b568bac18a85bb49af9d7fe91c441191012d314c",
            "git_blob": "5edc6e1cb2c205d1ef26ae8fefc6c8ed48286479"
        },
        "helper": {
            "bytes": 21520,
            "sha256": "210c3d926061bfaf6cc8ab11bcf5a52f556f2897a5789bd07aec7f76320836b8",
            "git_blob": "0f8f1fc9f2b61243b450a4c2696c1f88a6891d1c"
        }
    },
    "public-current-service-source-a205-v7": {
        "binding": {
            "bytes": 710942,
            "sha256": "54f8143e5fbdf58a9f2e14c12c0a3e2e7e8d83e599823fe87c24eb2faecf67f4",
            "git_blob": "ff80a8b7fe8368df90852c6a541bae77af6db4f7"
        },
        "map": {
            "bytes": 1002495,
            "sha256": "f762bbd20f74d14c2e3c91a861d3bfb53c94e0f96403d3d656ee21cc18c857e7",
            "git_blob": "c2cbe51ba2716446c8f64aa62b72fd901242c82a"
        },
        "helper": {
            "bytes": 21520,
            "sha256": "bb52440a4d44d7767f853cc1e479b92dace02bdb95ac8e6e7f1e0d6631466e94",
            "git_blob": "02c39b18fb5ee939095edfdc574e0e5e09371e72"
        }
    },
    "public-current-service-source-a205-v6": {
        "binding": {
            "bytes": 705827,
            "sha256": "e63b4ed80b690ba1a40955cd333b72ded5003e99a1e9603eb976baa8afc2b49c",
            "git_blob": "dc5e63057f64ac20c1317eb5d00be1001530e189"
        },
        "map": {
            "bytes": 995195,
            "sha256": "d2c53ddb67ef9d8f0335de5d5e0fc50ecd5b952ddf6c12fc084f990dc276839a",
            "git_blob": "9fe1fe5efbbc1714847b8c4c86e13852b541804d"
        },
        "helper": {
            "bytes": 21519,
            "sha256": "2b9c65620cdb9b7b97dd91fc5cae529aab9ed69d6ebd0191cbcc31901f08d668",
            "git_blob": "769bca2edc9177049acf9b80863adc85dfc9b60a"
        }
    },
    "public-current-service-source-a205-v5": {
        "binding": {
            "bytes": 700208,
            "sha256": "1f72610966cf410b834a7ee1f6fdd093315b2e97a8e906883fe2614a81ec11bd",
            "git_blob": "f6df21f2ffba1516e6f55ea512eba97e76c6b1cb"
        },
        "map": {
            "bytes": 987144,
            "sha256": "7eeaaa04edf401869b63f7af6d57a5d123c5c9ea81b149d80b163c18d603a13c",
            "git_blob": "7adb6c0f3114dbe77969ca86a15a73343db3bfdc"
        },
        "helper": {
            "bytes": 21519,
            "sha256": "4882a378af422b2d9bab8347a9641fa22f6b8ae8e1f1ea7b34136ce65e6e42b9",
            "git_blob": "5d5dcf8f6c4cc6195ade466d15fea048997357ae"
        }
    },
    "public-current-service-source-a205-v4": {
        "binding": {
            "bytes": 696375,
            "sha256": "7c673682a67329f695211bf7fc8dedcac830b17fd6ff02cd8d8a108e7154c7b0",
            "git_blob": "e7aeef679c459eebe5176fa6466fae6ee45288ab"
        },
        "map": {
            "bytes": 981612,
            "sha256": "79da1a1862e48d1030053c06f65b9dfbe0d7733e874d179820f1c7b277ec1eec",
            "git_blob": "bc45d98f79c61608d3799d63c4f824372be92f63"
        },
        "helper": {
            "bytes": 21519,
            "sha256": "a2549b8395925f76e29775e91105cecabf651a7daa9ac0f2d07bdbaea6e0087d",
            "git_blob": "7c1e1f2befc3c3904b31e50b1ad61f01a1acf5c5"
        }
    },
    "public-current-service-source-a205-v3": {
        "binding": {
            "bytes": 681264,
            "sha256": "dadb63e8b4cfdaa79db9f621b4788a839ab7b2a009c63a22216d139fd19f2748",
            "git_blob": "c0c6749919ae0d26fc50a70c0855c096e3c70a1a"
        },
        "map": {
            "bytes": 960507,
            "sha256": "db304080405d6f23d8d795ba6085a047d33e0ee9afcb8ac745b837f56a6c19bb",
            "git_blob": "7b142509a2462a9b3da0665a797316331f6e5d52"
        },
        "helper": {
            "bytes": 21519,
            "sha256": "a4d285360d10bbef0fb0f4dc5f6539b80225307410d3ccc69124956804afa8d6",
            "git_blob": "36c2ef75b5c904b6705034d672eea6189d0f7d4e"
        }
    },
    "public-current-service-source-a205-v2": {
        "binding": {
            "bytes": 661452,
            "sha256": "6d62bc0e1ccca3c74383838a8c7b9aa68f688ec51f5f2c9303d32036431e3ffc",
            "git_blob": "134c5175eb8961019f0fd2b8026587d630b2ca48"
        },
        "map": {
            "bytes": 772438,
            "sha256": "521d957f2221c93a1971ba408da69116ff3039fbc83c3dd8a43b02ecc97ae8f8",
            "git_blob": "b40f4c541f415048ba7425aede8a40a626854d18"
        },
        "helper": {
            "bytes": 21519,
            "sha256": "01755ade4820f6847d6734a482ba6ac58dc457fe7ba8ad069a4c68cf867b330f",
            "git_blob": "d6b35e4f9e6336accc368b4df41da4715667295c"
        }
    },
    "public-current-service-source-a205-v1": {
        "binding": {
            "bytes": 652818,
            "sha256": "c9a3fe5d6acc2635af5d0fb6a7d1a5d4de2ed320f944fbb1aad62d7120cf9153",
            "git_blob": "e4a1400b4e2f7d77d6a742c8fb0fd7cb2787e01a"
        },
        "map": {
            "bytes": 760078,
            "sha256": "00d326ae5e1e0dfe3256d9712368d6b3e8b03f14164eb47fddc57be5721af60a",
            "git_blob": "eb27752145c5e215416fc5a7340027380fc936a7"
        },
        "helper": {
            "bytes": 21519,
            "sha256": "af1d0ba6115475951d2cf3d23acf999e3c7d11890fdaae95451bafe8b65cf149",
            "git_blob": "c912d84cd5b0e534583c466202f8907faab8496f"
        }
    },
    "public-compact-dispatch-current-v1": {
        "binding": {
            "bytes": 568086,
            "sha256": "36acc3363ec4dc3ab86b5eb86ca0a0936f40b8f6f2b86e4baaf615f7bd5b1c84",
            "git_blob": "8f23e4350318bb55395c806c419e04cf1e662758"
        },
        "map": {
            "bytes": 452260,
            "sha256": "83fc638b540557568366314b45643b681fca7dfbd333871fa77029b1973ea486",
            "git_blob": "a811aca76dff0c3fe846af969079133520c2ee93"
        },
        "helper": {
            "bytes": 21519,
            "sha256": "a67b776d1fb2e3c4cac821220f954f584163f913646b685251f68a2e5d019d8a",
            "git_blob": "465e9667fe2db36ac5d2f04cc1fb186bd5ebc9bb"
        }
    },
    "public-process-wait-postfork-current-v1": {
        "binding": {
            "bytes": 563782,
            "sha256": "95b8677e6a18cf27e64a04bb78ef8d15c4b8fcd61aa2a0f8410345fa982a82bb",
            "git_blob": "76b05bac4a2112ac2a174692d5e8e32caef2d0f4"
        },
        "map": {
            "bytes": 445661,
            "sha256": "77419b30d3c3e4568e80a82803aa3d4811a081ec455dae9f9c3391e8e0d22315",
            "git_blob": "e5d333f0992d27573699ab6c144f17cb9074d49f"
        },
        "helper": {
            "bytes": 21515,
            "sha256": "8bcb1dc489e79628c7d60df132ce724037d6a592ad97cc5079067338b1274e1a",
            "git_blob": "db42811a6c3d0da8caf1c1e346b022662d023537"
        }
    },
    "public-process-wait-current-v1": {
        "binding": {
            "bytes": 561174,
            "sha256": "db8f8c2ac908b5e633e264095a34be6bac01402252c7e4f93d775af840ad89e1",
            "git_blob": "68a1a78b46b360dca1fee076e9aadc8a53c65601"
        },
        "helper": {
            "bytes": 21515,
            "sha256": "57d34e102a0d3a8c1449b0fab0e5eee26e3ca18ff25f152ee58df95e8491d24e",
            "git_blob": "e6fe171fbb7fc4e5a3771a5e328122f93e6a2998"
        },
        "map": {
            "bytes": 441919,
            "sha256": "0a65d3ecec94f88395fb1d712f49aaa976797ac780897cc6db5093e7743a51a1",
            "git_blob": "d4847c2bfafda024f37ab4c3cfc1daf96746cbcd"
        }
    },
    "public-host-processes-current-v1": {
        "binding": {
            "bytes": 548940,
            "sha256": "49590f57bcf315d90f0398c44c7b644ee731dd5c2be45e66dd67e30df8e37078",
            "git_blob": "792c3ae54f88df9f0bbe672f777a39090150c350"
        },
        "helper": {
            "bytes": 21508,
            "sha256": "7e11a3f8f6927902a2695bce165d097eae65bcc43a9bcca8a5dc63bc6f96b70e",
            "git_blob": "e7f8bb55bfeb3e18b854e23001ba375a2aa43d0f"
        },
        "map": {
            "bytes": 420875,
            "sha256": "a40276e4f9efa5f6fdb2a7d8e98a6479187de1913b9d50e11b9a52b45d28cf49",
            "git_blob": "77ca8e0f9b084c10ac6a9e4e66763fe776ed98c2"
        }
    },
    "public-host-processes-current-53ce7d73-retained-v1": {
        "binding": {
            "bytes": 547807,
            "sha256": "a663cdd74387c53b27137bcf608f7bd942986ce62e6cd8b9d1304a036ee9c1cc",
            "git_blob": "8e6b3fdb1415e1da868eec28dc2a2df57a992184"
        },
        "helper": {
            "bytes": 21508,
            "sha256": "1563337c10c03615c686f885931587e5c20795f620bd5aa4bb12e98bf2096afb",
            "git_blob": "5104afc7a5dd8fe63b577a7d9bf2aa82d889175f"
        },
        "map": {
            "bytes": 419256,
            "sha256": "1a9d8a18e311b2c9c9d90886816d8e12a0194f80bcf19b876dcef29921e81870",
            "git_blob": "402d83229161219d4a33dde29447835bdbcb803c"
        }
    },
    "public-host-processes-v1": {
        "binding": {
            "bytes": 436919,
            "sha256": "68d100748bed7255411da6b3a9072c90c7fbcc09dbe97b38490e6e5c8c812045",
            "git_blob": "40388e798b187cfb58d7c973724c944f3309d786"
        },
        "helper": {
            "bytes": 19123,
            "sha256": "8ce46a7fe568d677715e910243db3f236135e6caaf3e92a8714cf4c59523ba7a",
            "git_blob": "7c9873162cb37df255f43e1d8546b3b4252e3f63"
        },
        "map": {
            "bytes": 191398,
            "sha256": "ddeb904e291c40709aa2f91002d6f94e5dd3338855156fdf7ff94da7b468fd26",
            "git_blob": "097e63df69d5a23e1d64507ce9aeee391877929a"
        }
    },
    "public-runtime-clock-cache-v1": {
        "binding": {
            "bytes": 428242,
            "sha256": "8d7e6529993db91dc4da3bcbbf227feabe163d0895beaa2d26e93dc0166e9bae",
            "git_blob": "0cd6355f3aef14f0725535ee207124d124285713"
        },
        "helper": {
            "bytes": 19123,
            "sha256": "f1910ce00f6020d4a428cba842eb5df804816ea3f1af23a8dba0251a98a447ad",
            "git_blob": "31bc12059cde35c51422f901fddf2bccda598e04"
        },
        "map": {
            "bytes": 170229,
            "sha256": "eaa619e14dd46da2ba1c7cbc9da41f4d64cb68bc569b63252e21a85a07b7618e",
            "git_blob": "515dc4fef34b19cb69aed451e91fe321f31d474b"
        }
    },
    "public-runtime-closure-1bd43bd": {
        "binding": {"bytes": 427804,
            "sha256": "fc283ce5b642ba3938acc73e00e85bd2d423cd48ca1826d87ebc884dbdcf050e",
            "git_blob": "e0758d3cdae37c4ce7ae0852f7a177ad743eee37"},
        "helper": {"bytes": 19076,
            "sha256": "959444ba4bcf495830cee47ebd4c46b07082ef8f767e40e3a8c2eafd45325dca",
            "git_blob": "f5c597a7bcaefefbc5bc1d8a70433f40d2f6fff0"},
        "map": {"bytes": 168011,
            "sha256": "2caa2569b1e03c2779cab2f3c847652c5a30633c13d7fd5cbf095144bf138604",
            "git_blob": "91acc34c7bba6881c9d25bf5950cfc9f51e0b54b"},
    },
    "public-hia-service-v1": {
        "binding": NATIVE_PUBLIC_BINDING_PIN,
        "helper": NATIVE_PUBLIC_HELPER_PIN,
        "map": NATIVE_PUBLIC_MAP_PIN,
    },
    "public-process-list-v1": {
        "binding": {"bytes": 384536,
            "sha256": "4f7590b4f9a775264ee9d27aae5354efae8f2ad8defb220dd3fd4c4ecb7a08c3",
            "git_blob": "3f2c3e242dc746bcd0e486cc115b0ed9c747c53a"},
        "helper": {"bytes": 17598,
            "sha256": "ce7dac5e9f821ffbb6f033dc9f28fc7de1b129acc30beb0b1dd5b75ee258e4d0",
            "git_blob": "bdf3755d949677e144620fb6e67d8fa585764bc2"},
        "map": {"bytes": 115283,
            "sha256": "c0c96acb5858ce93c2a39eb1c2e3e228d3a93f1e9ade1437b4464d57f8c52f2c",
            "git_blob": "6744315c0943382bf98efe82dc2c606ac940c943"},
    },
    "public-process-list-service-host-v1": {
        "binding": {"bytes": 384536,
            "sha256": "93cf4315053801539cc4d2567c3223e289a2284ec6652c22103e3a08f26d2b51",
            "git_blob": "7f21713ab82e223f0e58a07edc621676f9106953"},
        "helper": {"bytes": 17598,
            "sha256": "f5f99e22dbe41e791c55daae4bdae9ca0bedb8cdf350506786061e093240b937",
            "git_blob": "d62c9118ef4356b9226b8a5c02b353a811f65218"},
        "map": {"bytes": 115283,
            "sha256": "f18c07d183c7a47c88548041acf66aa6a567e004b14e391f5cc0ce2d73747994",
            "git_blob": "6fbfde46c0ae4badcbeee1785be406b3c2dcacc2"},
    },
}
NATIVE_CATALOG_HELPER = "scripts/hia_native_current_catalog.py"
NATIVE_CATALOG_HELPER_PIN = {"bytes": 14907, "sha256": "71467327081a446cc0437234ff90f964e395b112dffb004da7db4886afbeab85",
                             "git_blob": "ea823a331c7d78125a6a01849b07996b1a0a6bef"}
NATIVE_PRIOR_ROOT = "authoring/current_hia_catalog_v1/public_base/"
NATIVE_PRIOR_BUILDER = "scripts/public_nine_build.py"
NATIVE_PRIOR_BUILDER_PIN = {"bytes": 44204, "sha256": "6ab24bf48a1e92ea94bd4373b08292b9f3a70333b4e55d4551f112fec42efe79",
                            "git_blob": "9f55a2703fd123dde794e950a6b492e0541a8e59"}
NATIVE_INODE_PROFILE = "tests/hia_native/historical_public58/INODE_PROJECTION.json"
NATIVE_INODE_PROFILE_PIN = {"bytes": 162623, "sha256": "0552a7f6896d6eb65ae6fae89f0a40e2b9a9e47dd2d61c39b93e9abf1d12f139",
                            "git_blob": "e6d392408cea5d5d63bb727a35bcbf6aa6fe5c67"}
NATIVE_CATALOG_MEMBER = "native/config_validation_span_hia_catalog_v1.hepta"
NATIVE_CATALOG_MEMBER_PIN = {"bytes": 410970, "sha256": "4a21d79f3307a2e77fa6bac513d2ca410ed0d9394759e159dd2c1bab9ac6ecee",
                             "git_blob": "3c14611fda7e115827ac2e6b1b3945fe95de82b3"}
# These complete, reviewed SSH source tuples are outside the old public graph.
# They remain in the current source and are excluded only from its historical
# admission copy. Neither this relation nor the old reader qualifies them.
NATIVE_SSH_POLICY = {"bytes": 39884, "sha256": "dc1e50147ac55bbf00747c213c8cf0b171301f7edcca7a68177190278ed3d4aa",
                     "git_blob": "09672476edaab7da40f8b96ce8336a2df92da360"}
NATIVE_SSH_FDPASS_ASSEMBLY_V2 = {"bytes": 977,
    "sha256": "a94b4351b3e314b4debb3611c2d8b7b6d3c3482d148f2b46853a949ca3cfc27e",
    "git_blob": "20fe45bfdb095338d5917dab08475664fa7d7a5b"}
# Retained native/ data and documentation are copied unchanged. Every other
# suffix belongs to the implementation domain, including C and assembly, and
# must be part of one complete reviewed tuple before the private projection.
NATIVE_DATA_SUFFIXES = frozenset({".json", ".md", ".txt", ".pseudo"})
NATIVE_SSH_PROFILES = {
    "none": {},
    "87be943": {
        "native/ssh_proxy_policy.hepta": NATIVE_SSH_POLICY,
        "native/ssh_proxy_inventory.hepta": {"bytes": 170102,
            "sha256": "bf013251e450793694251195eaec4e00a0365e06969653a98a0e31feb53a15c6",
            "git_blob": "41b8cb19e9121c5beeb80e3bd70666f10c97a7f3"},
        "native/ssh_proxy_fdpass_linux.c": {"bytes": 14617,
            "sha256": "2ede0025f5a0b1d56b9d9775f22533e449d1d61edcc9c4aa784399884a25330a",
            "git_blob": "d298b93b98aeff08723c589d1e22d062be379e8c"},
        "native/ssh_proxy_fdpass_linux.S": {"bytes": 714,
            "sha256": "608832e7bfc435143677c0291f7f26dd0ec23b61235d3545f55a7e009d236fd0",
            "git_blob": "de122889ad6ffb08b9ec64d90fbdb21cff59aa4e"},
    },
    "5c36929": {
        "native/ssh_proxy_policy.hepta": NATIVE_SSH_POLICY,
        "native/ssh_proxy_inventory.hepta": {"bytes": 275204,
            "sha256": "75f0bf6ac8ac315f6948f20c8ee66a50f941cdc39eb206f438d81f267a7db7b7",
            "git_blob": "31b0e3e7d5ce777568385f64ae0fcc6dc5e8f524"},
        "native/ssh_proxy_diagnostics.hepta": {"bytes": 271177,
            "sha256": "6b4a7805579c1b3228422ab2dd86d7d9f9782da01779f71035deffbde52a7a42",
            "git_blob": "83604dfb8a2903608e9e4af9ba28b72995603319"},
        "native/ssh_proxy_fdpass_linux.c": {"bytes": 27241,
            "sha256": "9b44f52f4c43e3ccc4947d1147305d32c27cf50583a0e832d0babd332a93c1bd",
            "git_blob": "ba57e7b146292a3a5cce76b6323fbf22f08d0a7c"},
        "native/ssh_proxy_fdpass_linux.S": NATIVE_SSH_FDPASS_ASSEMBLY_V2,
    },
    "7cbee2d": {
        "native/ssh_proxy_policy.hepta": NATIVE_SSH_POLICY,
        "native/ssh_proxy_inventory.hepta": {"bytes": 290882,
            "sha256": "e5dea74b80ddf8ed3acb5db8654bd9ef45d9dbf8047b1c39a36e0d735606bc42",
            "git_blob": "876dafde4d72787a3bcfde4dbc5b183abd5b34eb"},
        "native/ssh_proxy_diagnostics.hepta": {"bytes": 353871,
            "sha256": "df1aafba24687a15a2193ce1ee8c1e6e6152273bc656bdfcf3ca5d1ac6ab2963",
            "git_blob": "75a6e1365935bbc059b58267cd028975d750d333"},
        "native/ssh_proxy_fdpass_linux.c": {"bytes": 28838,
            "sha256": "95020a079c2c7e12b7881d075bf6966da34fa3246b59236143488a10ed255b04",
            "git_blob": "776c417b271225972a704735e9d3edc35336f57c"},
        "native/ssh_proxy_fdpass_linux.S": NATIVE_SSH_FDPASS_ASSEMBLY_V2,
    },
    "ad205ba": {
        "native/ssh_proxy_policy.hepta": NATIVE_SSH_POLICY,
        "native/ssh_proxy_inventory.hepta": {"bytes": 291203,
            "sha256": "2f7c6991cb6e99a896a0780096ab67c3257b5131470cc92073fbf390fffa6a00",
            "git_blob": "4ffd11645116d39ddde67dd50501680d26b42b36"},
        "native/ssh_proxy_diagnostics.hepta": {"bytes": 385048,
            "sha256": "134a13ac8af4bcacb004b6bc780754e903d1f36227e22a45c49b09e4b562f6bf",
            "git_blob": "f834b973233935965fa87b9ca2503a0425197c20"},
        "native/ssh_proxy_fdpass_linux.c": {"bytes": 29747,
            "sha256": "1e8e318cf9297153ad707f6765483f4cc631781989b7a634ac0cb17bef63606a",
            "git_blob": "08d2691a530d0f4e1b6c946cfd99636431dcf1de"},
        "native/ssh_proxy_fdpass_linux.S": NATIVE_SSH_FDPASS_ASSEMBLY_V2,
    },
    # d570c91 retains these exact five fb22610 inputs; it is the same profile.
    "fb22610": {
        "native/ssh_proxy_policy.hepta": NATIVE_SSH_POLICY,
        "native/ssh_proxy_inventory.hepta": {"bytes": 291203,
            "sha256": "2f7c6991cb6e99a896a0780096ab67c3257b5131470cc92073fbf390fffa6a00",
            "git_blob": "4ffd11645116d39ddde67dd50501680d26b42b36"},
        "native/ssh_proxy_diagnostics.hepta": {"bytes": 390958,
            "sha256": "5749e986e1d43cc6bcd9201c9adfa333322deaae5a1a260b274a457c94eec219",
            "git_blob": "be0e476eaee2da644b493a03180c0e48d184a417"},
        "native/ssh_proxy_fdpass_linux.c": {"bytes": 31710,
            "sha256": "d5d02440d835bd46bddceb7fa027e85362ce62a0bf6e3f39967f7c20266668fc",
            "git_blob": "4ecafbd1206ccec472284e8a25b51b8a3a6ac3d3"},
        "native/ssh_proxy_fdpass_linux.S": NATIVE_SSH_FDPASS_ASSEMBLY_V2,
    },
    "0d1d854": {
        "native/ssh_proxy_policy.hepta": NATIVE_SSH_POLICY,
        "native/ssh_proxy_inventory.hepta": {"bytes": 291203,
            "sha256": "6863732ffebc74d2eb5e984519b1f65588bab1120234c41dc7b35c977b26beef",
            "git_blob": "3892f8d80de035c8955929521f8ea3d68e749f37"},
        "native/ssh_proxy_diagnostics.hepta": {"bytes": 390958,
            "sha256": "5749e986e1d43cc6bcd9201c9adfa333322deaae5a1a260b274a457c94eec219",
            "git_blob": "be0e476eaee2da644b493a03180c0e48d184a417"},
        "native/ssh_proxy_fdpass_linux.c": {"bytes": 31710,
            "sha256": "d5d02440d835bd46bddceb7fa027e85362ce62a0bf6e3f39967f7c20266668fc",
            "git_blob": "4ecafbd1206ccec472284e8a25b51b8a3a6ac3d3"},
        "native/ssh_proxy_fdpass_linux.S": NATIVE_SSH_FDPASS_ASSEMBLY_V2,
    },
    "cb6445d": {
        "native/ssh_proxy_policy.hepta": {"bytes": 39884,
            "sha256": "dc1e50147ac55bbf00747c213c8cf0b171301f7edcca7a68177190278ed3d4aa",
            "git_blob": "09672476edaab7da40f8b96ce8336a2df92da360"},
        "native/ssh_proxy_inventory.hepta": {"bytes": 291203,
            "sha256": "6863732ffebc74d2eb5e984519b1f65588bab1120234c41dc7b35c977b26beef",
            "git_blob": "3892f8d80de035c8955929521f8ea3d68e749f37"},
        "native/ssh_proxy_diagnostics.hepta": {"bytes": 391673,
            "sha256": "ce0235103ecc442886a387e689d796f3f325d33b75f40323b5241f772eec997a",
            "git_blob": "119e51f091e089a6f1501655bcd11dd439f95200"},
        "native/ssh_proxy_fdpass_linux.c": {"bytes": 31710,
            "sha256": "d5d02440d835bd46bddceb7fa027e85362ce62a0bf6e3f39967f7c20266668fc",
            "git_blob": "4ecafbd1206ccec472284e8a25b51b8a3a6ac3d3"},
        "native/ssh_proxy_fdpass_linux.S": {"bytes": 977,
            "sha256": "a94b4351b3e314b4debb3611c2d8b7b6d3c3482d148f2b46853a949ca3cfc27e",
            "git_blob": "20fe45bfdb095338d5917dab08475664fa7d7a5b"},
    },
    "a24e5fb": {
        "native/ssh_proxy_policy.hepta": {"bytes": 39884,
            "sha256": "dc1e50147ac55bbf00747c213c8cf0b171301f7edcca7a68177190278ed3d4aa",
            "git_blob": "09672476edaab7da40f8b96ce8336a2df92da360"},
        "native/ssh_proxy_inventory.hepta": {"bytes": 291203,
            "sha256": "6863732ffebc74d2eb5e984519b1f65588bab1120234c41dc7b35c977b26beef",
            "git_blob": "3892f8d80de035c8955929521f8ea3d68e749f37"},
        "native/ssh_proxy_diagnostics.hepta": {"bytes": 395698,
            "sha256": "eff8f29f3b8345f876c8de51245866f78804630895ff60082f0f9a8cba410d35",
            "git_blob": "3cbeac0e803aeee394cfe95f6c4770febd15d25f"},
        "native/ssh_proxy_fdpass_linux.c": {"bytes": 33211,
            "sha256": "b4a485410803fb2da6b03e0c08da649082c40c797c4ec8c0c6bb5133e936e169",
            "git_blob": "8a37fc362ff067b0e4eca9686457aa9d8ea784e5"},
        "native/ssh_proxy_fdpass_linux.S": {"bytes": 977,
            "sha256": "a94b4351b3e314b4debb3611c2d8b7b6d3c3482d148f2b46853a949ca3cfc27e",
            "git_blob": "20fe45bfdb095338d5917dab08475664fa7d7a5b"},
    },
    'cc2889a': {'native/ssh_proxy_policy.hepta': {'bytes': 39884,
                                       'sha256': 'dc1e50147ac55bbf00747c213c8cf0b171301f7edcca7a68177190278ed3d4aa',
                                       'git_blob': '09672476edaab7da40f8b96ce8336a2df92da360'},
     'native/ssh_proxy_inventory.hepta': {'bytes': 291203,
                                          'sha256': '6863732ffebc74d2eb5e984519b1f65588bab1120234c41dc7b35c977b26beef',
                                          'git_blob': '3892f8d80de035c8955929521f8ea3d68e749f37'},
     'native/ssh_proxy_diagnostics.hepta': {'bytes': 395698,
                                            'sha256': 'eff8f29f3b8345f876c8de51245866f78804630895ff60082f0f9a8cba410d35',
                                            'git_blob': '3cbeac0e803aeee394cfe95f6c4770febd15d25f'},
     'native/ssh_proxy_fdpass_linux.c': {'bytes': 33354,
                                         'sha256': '339b06ea95095b052626964f05f97d8192cbad05920f474671be96957b08a56d',
                                         'git_blob': '3de8650da816310b8dd8dafc99d02e976fc170ed'},
     'native/ssh_proxy_fdpass_linux.S': {'bytes': 977,
                                         'sha256': 'a94b4351b3e314b4debb3611c2d8b7b6d3c3482d148f2b46853a949ca3cfc27e',
                                         'git_blob': '20fe45bfdb095338d5917dab08475664fa7d7a5b'}},
    '071ec41': {'native/ssh_proxy_policy.hepta': {'bytes': 39884,
                                       'sha256': 'dc1e50147ac55bbf00747c213c8cf0b171301f7edcca7a68177190278ed3d4aa',
                                       'git_blob': '09672476edaab7da40f8b96ce8336a2df92da360'},
     'native/ssh_proxy_inventory.hepta': {'bytes': 291203,
                                          'sha256': '6863732ffebc74d2eb5e984519b1f65588bab1120234c41dc7b35c977b26beef',
                                          'git_blob': '3892f8d80de035c8955929521f8ea3d68e749f37'},
     'native/ssh_proxy_diagnostics.hepta': {'bytes': 395698,
                                            'sha256': 'eff8f29f3b8345f876c8de51245866f78804630895ff60082f0f9a8cba410d35',
                                            'git_blob': '3cbeac0e803aeee394cfe95f6c4770febd15d25f'},
     'native/ssh_proxy_fdpass_linux.c': {'bytes': 33818,
                                         'sha256': 'b27eabefbf82f01a7e9b106f6418c3b0da4f28000448800bd3d5a722919aebd2',
                                         'git_blob': '97b8db43826f3c737a2b00c1d3a4cf15c6f97a0a'},
     'native/ssh_proxy_fdpass_linux.S': {'bytes': 977,
                                         'sha256': 'a94b4351b3e314b4debb3611c2d8b7b6d3c3482d148f2b46853a949ca3cfc27e',
                                         'git_blob': '20fe45bfdb095338d5917dab08475664fa7d7a5b'}},
    '184cdb7': {'native/ssh_proxy_policy.hepta': {'bytes': 39884,
                                       'sha256': 'dc1e50147ac55bbf00747c213c8cf0b171301f7edcca7a68177190278ed3d4aa',
                                       'git_blob': '09672476edaab7da40f8b96ce8336a2df92da360'},
     'native/ssh_proxy_inventory.hepta': {'bytes': 291203,
                                          'sha256': '6863732ffebc74d2eb5e984519b1f65588bab1120234c41dc7b35c977b26beef',
                                          'git_blob': '3892f8d80de035c8955929521f8ea3d68e749f37'},
     'native/ssh_proxy_diagnostics.hepta': {'bytes': 395698,
                                            'sha256': 'eff8f29f3b8345f876c8de51245866f78804630895ff60082f0f9a8cba410d35',
                                            'git_blob': '3cbeac0e803aeee394cfe95f6c4770febd15d25f'},
     'native/ssh_proxy_fdpass_linux.c': {'bytes': 33895,
                                         'sha256': 'bbfa002d2a4d5e2a27837fb4fbcb42b7f7b0782b5ca4019c3948bd3edf70687b',
                                         'git_blob': '2890b08c7c15595f9ef42494a27996be0ec69a8c'},
     'native/ssh_proxy_fdpass_linux.S': {'bytes': 977,
                                         'sha256': 'a94b4351b3e314b4debb3611c2d8b7b6d3c3482d148f2b46853a949ca3cfc27e',
                                         'git_blob': '20fe45bfdb095338d5917dab08475664fa7d7a5b'}},
    'e1acd91': {'native/ssh_proxy_policy.hepta': {'bytes': 39884,
                                       'sha256': 'dc1e50147ac55bbf00747c213c8cf0b171301f7edcca7a68177190278ed3d4aa',
                                       'git_blob': '09672476edaab7da40f8b96ce8336a2df92da360'},
     'native/ssh_proxy_inventory.hepta': {'bytes': 291203,
                                          'sha256': '6863732ffebc74d2eb5e984519b1f65588bab1120234c41dc7b35c977b26beef',
                                          'git_blob': '3892f8d80de035c8955929521f8ea3d68e749f37'},
     'native/ssh_proxy_diagnostics.hepta': {'bytes': 395698,
                                            'sha256': 'eff8f29f3b8345f876c8de51245866f78804630895ff60082f0f9a8cba410d35',
                                            'git_blob': '3cbeac0e803aeee394cfe95f6c4770febd15d25f'},
     'native/ssh_proxy_fdpass_linux.c': {'bytes': 34078,
                                         'sha256': '9245091abd9f2bba17cea9d07a3e0947edcc0d4f6cfe6755069a1323d36e6daf',
                                         'git_blob': '400d848eeba54d245bb85cfe959d9c11eb9df8ec'},
     'native/ssh_proxy_fdpass_linux.S': {'bytes': 977,
                                         'sha256': 'a94b4351b3e314b4debb3611c2d8b7b6d3c3482d148f2b46853a949ca3cfc27e',
                                         'git_blob': '20fe45bfdb095338d5917dab08475664fa7d7a5b'}},
}
MIGRATION_REFERENCE_ROOT = ".github/source_reference/migration_d3d75c/"
MIGRATION_PRIOR_PINS = {
    "native/migration_target.json": {"bytes": 85834,
        "sha256": "bd9f0bb49581c14ae1705d424931c009a056d2079168c46b1ae0cac104805b72",
        "git_blob": "8a027392f755e65ca8ee4a05ad18f4936366da76"},
    "native/migration.json": {"bytes": 101823,
        "sha256": "cfbc124b6452cb52dbd3e15a43b43cb0f750a6a1e9c9e4069b94a47d72cb7efb",
        "git_blob": "7a5001ffc88856101d7cdf5981fabe87f2e204fa"},
}
MIGRATION_CURRENT_PINS = {
    "native/migration_target.json": {"bytes": 85834,
        "sha256": "eb5fbcca4c7e917bea76d027d780a762121fb196e0dae879c95d264a926e5b40",
        "git_blob": "73fdf975c9767f6c47286a0a6f75b7e59e6dfdd7"},
    "native/migration.json": {"bytes": 101823,
        "sha256": "5275e2271acf3836a383e5d577d7fa3550d54448ed90605a0ec7a96d1134e5c4",
        "git_blob": "73df98485e92da75088e9a6265a9d408b14926ff"},
}
MIGRATION_CLOSURE_PINS = {
    "native/migration_target.json": MIGRATION_CURRENT_PINS["native/migration_target.json"],
    "native/migration.json": {"bytes": 131213,
        "sha256": "825a397bd15076a9eefbf3982753415775f8955f0eb5b1fc2e648df10f359a68",
        "git_blob": "cb44e14a16f39722c9009908dfb6afd43181ea21"},
}
MIGRATION_HOST_PROCESSES_PINS = {'native/migration_target.json': {'bytes': 85834, 'sha256': 'eb5fbcca4c7e917bea76d027d780a762121fb196e0dae879c95d264a926e5b40', 'git_blob': '73fdf975c9767f6c47286a0a6f75b7e59e6dfdd7'}, 'native/migration.json': {'bytes': 131627, 'sha256': '94b70ac0f17877c4d32ef34dba240039b2107eb134ddb2f803a94bf61819a48f', 'git_blob': '6bc6e6b89db339439d636b901ac123321c5530cc'}}
HOST_PROCESSES_SOURCE_REGISTRATION = {'source': 'native/runtime_mcp_sources.json#source_registration', 'identity': {'bytes': 18546, 'sha256': '8046f82373916f8b3968f9921da4322c2722c5e4138fde62c580fbd0dfd6346c'}, 'declaration_count': 136, 'source_registered_route_count': 36, 'source_unregistered_route_count': 100, 'current_product_qualified': False, 'whole_runtime_replaced': False, 'production_activated': False, 'old_stack_removal_qualified': False}
MIGRATION_CURRENT_PUBLIC_PINS = {'native/migration_target.json': {'bytes': 85834, 'sha256': 'eb5fbcca4c7e917bea76d027d780a762121fb196e0dae879c95d264a926e5b40', 'git_blob': '73fdf975c9767f6c47286a0a6f75b7e59e6dfdd7'}, 'native/migration.json': {'bytes': 132488, 'sha256': '5f3599c8a99e07202d780bbdbb3be3b8d3e2e1ae26375e9cf61b421cee2fc7a6', 'git_blob': 'b03e328577438630b337153a2b7d957f50eea579'}}
CURRENT_PUBLIC_SOURCE_REGISTRATION = {'source': 'native/runtime_mcp_sources.json#source_registration', 'identity': {'bytes': 19391, 'sha256': 'fb7cb4d6fee937b2a9ec30fa1f3af2fa6af126f964ac9587cd465740ee6fe8e0'}, 'declaration_count': 136, 'source_registered_route_count': 38, 'source_unregistered_route_count': 98, 'current_product_qualified': False, 'whole_runtime_replaced': False, 'production_activated': False, 'old_stack_removal_qualified': False}
MIGRATION_PROCESS_WAIT_PINS = {'native/migration_target.json': {'bytes': 85834, 'sha256': 'eb5fbcca4c7e917bea76d027d780a762121fb196e0dae879c95d264a926e5b40', 'git_blob': '73fdf975c9767f6c47286a0a6f75b7e59e6dfdd7'}, 'native/migration.json': {'bytes': 132897, 'sha256': '5bf793154fca55aee10a934c578dd60ac645d5f518bca99c6b2f54840db1d24c', 'git_blob': 'cd90469759d951f77ff5ea3bf3daed6e2faa7608'}}
PROCESS_WAIT_SOURCE_REGISTRATION = {'source': 'native/runtime_mcp_sources.json#source_registration', 'identity': {'bytes': 19778, 'sha256': '3bcd1f4c9adc3fa05b6228622845941f3de190f6d473ef01f2a4603cade6f3ae'}, 'declaration_count': 136, 'source_registered_route_count': 39, 'source_unregistered_route_count': 97, 'current_product_qualified': False, 'whole_runtime_replaced': False, 'production_activated': False, 'old_stack_removal_qualified': False}
MIGRATION_COMPACT_DISPATCH_PINS = {'native/migration_target.json': {'bytes': 85834, 'sha256': 'eb5fbcca4c7e917bea76d027d780a762121fb196e0dae879c95d264a926e5b40', 'git_blob': '73fdf975c9767f6c47286a0a6f75b7e59e6dfdd7'}, 'native/migration.json': {'bytes': 132897, 'sha256': '0357897a0d32af34d9d6f00fc3cb38dc3129c39057ad222eadec6884adc23e65', 'git_blob': '58a7242b9fe251fb772260ae34ff30e5b28edc29'}}
COMPACT_DISPATCH_SOURCE_REGISTRATION = {'source': 'native/runtime_mcp_sources.json#source_registration', 'identity': {'bytes': 19782, 'sha256': '594ccc47dd1f849e5af65dcf7c5b2c7a15980520066333af268c9fec301e0903'}, 'declaration_count': 136, 'source_registered_route_count': 39, 'source_unregistered_route_count': 97, 'current_product_qualified': False, 'whole_runtime_replaced': False, 'production_activated': False, 'old_stack_removal_qualified': False}
RUNTIME_REFERENCE_PROFILE = "tests/hia_native/historical_public58/REFERENCE_PROFILE.json"
RUNTIME_REFERENCE_PROFILE_PIN = {"bytes": 20051,
    "sha256": "aaad4c09937ba2c227a316e32ff0cd2beaa7de4f3c2358bf14c1533668c856ce",
    "git_blob": "0659b11c6760d02bb63208348188d23d891b34c4"}
RUNTIME_REFERENCE_ROOT = ".github/source_reference/runtime_reference_131/"
RUNTIME_REFERENCE_PRIOR_PINS = {
    "src/mcp/hia_provider.rs": {"bytes": 31548,
        "sha256": "6af5e3b2860a2b0a0b68cf6d9f5726418d3b77eb382ff6b4ca38eabd88864bc5",
        "git_blob": "9bea0a5c886708cd9e9a104c12e0b9f4130024f1"},
    "src/mcp/runtime/config.rs": {"bytes": 29323,
        "sha256": "e4129a31dd5312be4d97ac9f68508f760bdb5a9e77c769fe65cd807f1ab73502",
        "git_blob": "908ddbd2f502b4a48123b200521ab0e6fbda4756"},
    "src/mcp/runtime/config_tests.rs": {"bytes": 21470,
        "sha256": "1a7e8d9505579ee23f5c1d59d111d01bbba2f7cb8528e212a14ecc68b40e2ae8",
        "git_blob": "645cb720e7c4c14774060aec7b782ef691211c9b"},
}
RUNTIME_REFERENCE_CURRENT_PINS = {
    "src/mcp/hia_provider.rs": {"bytes": 33603,
        "sha256": "95dc45f0d47ee441a5ae945561fb501385d63f656c86248430fec0cc6a835c8a",
        "git_blob": "a435f3077b30c7d7b2da9c55a74b80d39116cd0e"},
    "src/mcp/runtime/config.rs": {"bytes": 29552,
        "sha256": "229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc",
        "git_blob": "99cdba73115841250adc382daee852620e1ca7ec"},
    "src/mcp/runtime/config_tests.rs": {"bytes": 23193,
        "sha256": "0774139dcda37c13f95644b68881a4e93d8f8912d646ffd57f6f76c655d4d6bf",
        "git_blob": "5f1aa53f83bd2c9ec71d40f42eb55b55f1694bc6"},
}
RUNTIME_REFERENCE_MAP = ".github/scripts/hia_runtime_closure_reference_relation.json"
RUNTIME_REFERENCE_MAP_PIN = {"bytes": 53938,
    "sha256": "75f46ae1e627a9018055de6ab347300dca6e28f155c6a9680de817cde1e5b0a4",
    "git_blob": "22ee23033522cbedd2e8cccc11e017c7dc8bab46"}
PREFIX = "tests/hia_native/historical_public58/"
DIRECTORIES = ("native", "asm", "scripts", "src", "tests", ".github", "authoring",
               "vendor", "runtime_support", "qualification")
ROOT_FILES = ("Cargo.toml", "Cargo.lock", "rustfmt.toml", "README.md", "AGENTS.md")
CONTROL_NAMES = (
    "test_migration_target.py", "test_evidence_snapshot.py", "test_native_pipeline.py",
    "test_public_routes_projection.py", "test_batch_recipe_routing.py",
    "test_shell_process_spawn_capture.py",
)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def regular(root, name):
    relative = Path(name)
    require(not relative.is_absolute() and ".." not in relative.parts, "ordinary relative source path required")
    path = root / relative
    require(path.resolve(strict=True) == path and not path.is_symlink()
            and stat.S_ISREG(path.stat().st_mode), "ordinary source file required: " + str(name))
    return path.read_bytes(), stat.S_IMODE(path.stat().st_mode)


def file_names(root):
    names = set()
    for name in DIRECTORIES:
        folder = root / name
        if not folder.exists():
            continue
        require(folder.resolve(strict=True) == folder and folder.is_dir(), "ordinary source directory required")
        for path in folder.rglob("*"):
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            require(not path.is_symlink(), "source mapping refuses symbolic links")
            if not path.is_dir():
                names.add(path.relative_to(root).as_posix())
    names.update(name for name in ROOT_FILES if (root / name).exists())
    return sorted(names)


def snapshot(root):
    """Hash every original selected byte through retained directory descriptors.

    Each scan is fresh. Directory-relative no-follow opens avoid resolving the
    same ancestor chain for every file; nothing is admitted by a cached digest,
    timestamp alone, or a previous snapshot. The result has the original exact
    name/byte/mode domain and still refuses a changed or redirected source.
    """
    root = root.absolute()
    require(root.resolve(strict=True) == root and root.is_dir(), "ordinary source root required")
    result = {}
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW

    def stamp(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
                info.st_mtime_ns, info.st_ctime_ns)

    def read_file(parent, leaf, name):
        descriptor = os.open(leaf, flags | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(descriptor, "rb") as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode), "ordinary source file required: " + name)
            sha256 = hashlib.sha256()
            blob = hashlib.sha1(b"blob " + str(before.st_size).encode() + b"\0")
            size = 0
            while chunk := stream.read(1 << 20):
                size += len(chunk)
                sha256.update(chunk)
                blob.update(chunk)
            require(stamp(os.fstat(stream.fileno())) == stamp(before) and size == before.st_size,
                    "source file changed while reading: " + name)
            require(stamp(os.stat(leaf, dir_fd=parent, follow_symlinks=False)) == stamp(before),
                    "source file replaced while reading: " + name)
        result[name] = {"bytes": size, "sha256": sha256.hexdigest(),
                        "git_blob": blob.hexdigest(), "mode": stat.S_IMODE(before.st_mode)}

    def walk(parent, leaf, prefix):
        descriptor = os.open(leaf, flags | os.O_DIRECTORY, dir_fd=parent)
        try:
            before = os.fstat(descriptor)
            with os.scandir(descriptor) as entries:
                names = sorted(entry.name for entry in entries)
            for name in names:
                if name == "__pycache__":
                    continue
                info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
                relative = prefix + "/" + name
                if stat.S_ISDIR(info.st_mode):
                    walk(descriptor, name, relative)
                elif Path(name).suffix != ".pyc":
                    require(not stat.S_ISLNK(info.st_mode), "source mapping refuses symbolic links")
                    read_file(descriptor, name, relative)
            require(stamp(os.fstat(descriptor)) == stamp(before)
                    and stamp(os.stat(leaf, dir_fd=parent, follow_symlinks=False)) == stamp(before),
                    "source directory changed during scan: " + prefix)
        finally:
            os.close(descriptor)

    descriptor = os.open(root, flags | os.O_DIRECTORY)
    try:
        before = os.fstat(descriptor)
        for name in DIRECTORIES:
            folder = root / name
            if folder.exists():
                require(folder.resolve(strict=True) == folder and folder.is_dir(), "ordinary source directory required")
                if "__pycache__" not in root.parts:
                    walk(descriptor, name, name)
        for name in ROOT_FILES:
            if (root / name).exists():
                read_file(descriptor, name, name)
        require(stamp(os.fstat(descriptor)) == stamp(before)
                and stamp(root.stat()) == stamp(before), "source root changed during scan")
    finally:
        os.close(descriptor)
    return dict(sorted(result.items()))


def write_json(path, value, *, exclusive=True):
    with path.open("x" if exclusive else "w") as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write("\n")


def historical_workflows(source):
    raw, _ = regular(source, MAP)
    mapping = json.loads(raw)
    require(mapping["schema"] == "hepta.runtime.native-preparation-historical-input-map.v1"
            and mapping["historical_pass_relabelled"] is False
            and mapping["current_workflow_qualified"] is False, "historical-input mapping scope changed")
    restored = {}
    for name, record in mapping["files"].items():
        require(name.startswith(".github/workflows/") and name.endswith(".yml"),
                "only declared current workflow inputs may be mapped")
        current, _ = regular(source, name)
        previous = current
        for edit in reversed(record["edits"]):
            old, new = edit["old"].encode(), edit["current"].encode()
            require(new and previous.count(new) == edit["count"] and edit["count"] > 0,
                    "current workflow edit differs: " + name)
            previous = previous.replace(new, old)
        require(pin(previous) == record["historical_input"], "complete historical workflow input differs: " + name)
        replay = previous
        for edit in record["edits"]:
            old, new = edit["old"].encode(), edit["current"].encode()
            require(old and replay.count(old) == edit["count"], "ambiguous workflow forward edit: " + name)
            replay = replay.replace(old, new)
        require(replay == current, "current workflow forward replay differs: " + name)
        restored[name] = previous
    require(".github/workflows/hia-runtime-native.yml" in restored, "native workflow mapping is missing")
    return restored


def historical_products(source):
    """Map complete reviewed product tuples without qualifying their behavior.

    The original relations and their fixed identities remain unchanged. The
    helper, audit and closure freezes bind all three inputs, including mod.rs.
    Mixed tuples and unreviewed helper registration cannot use the two-file
    relation.
    """
    raw, _ = regular(source, PRODUCT_MAP)
    require(pin(raw) == PRODUCT_MAP_PIN, "complete frozen production input relation changed")
    relation = json.loads(raw)
    require(relation["schema"] == "hepta.runtime.production-historical-input-relation.v1"
            and relation["current_product_source_commit"] == "544f9b8fbea31129151d8503cb3d91e8b0d7ee75"
            and relation["historical_input_commit"] == "6a4b29ab7cf21111b4dcf5769bdb73ace07c6e62"
            and relation["historical_admission_only"] is True
            and all(relation[name] is False for name in ("current_product_qualified", "current_workflow_qualified",
                                                        "historical_pass_relabelled", "production_activated"))
            and set(relation["files"]) == {"src/mcp/runtime/jobs.rs", "src/mcp/server.rs"},
            "production input relation scope changed")
    helper_raw, _ = regular(source, HELPER_PRODUCT_MAP)
    require(pin(helper_raw) == HELPER_PRODUCT_MAP_PIN, "complete frozen helper input relation changed")
    helper = json.loads(helper_raw)
    require(helper["schema"] == "hepta.runtime.production-historical-input-relation.v1"
            and helper["current_product_source_commit"] == "9d6f0f2ffbe70753aa35a5961c0c0b37350f105c"
            and helper["historical_input_commit"] == relation["historical_input_commit"]
            and helper["historical_admission_only"] is True
            and all(helper[name] is False for name in ("current_product_qualified", "current_workflow_qualified",
                                                      "historical_pass_relabelled", "production_activated"))
            and set(helper["files"]) == {"src/mcp/mod.rs", "src/mcp/runtime/jobs.rs", "src/mcp/server.rs"}
            and all(helper["files"][name]["historical_input"] == row["historical_input"]
                    for name, row in relation["files"].items()),
            "helper input relation scope changed")
    audit_raw, _ = regular(source, AUDIT_PRODUCT_MAP)
    require(pin(audit_raw) == AUDIT_PRODUCT_MAP_PIN, "complete frozen audit input relation changed")
    audit = json.loads(audit_raw)
    require(audit["schema"] == helper["schema"]
            and audit["current_product_source_commit"] == AUDIT_PRODUCT_COMMIT
            and audit["historical_input_commit"] == helper["historical_input_commit"]
            and audit["historical_admission_only"] is True
            and all(audit[name] is False for name in ("current_product_qualified", "current_workflow_qualified",
                                                       "historical_pass_relabelled", "production_activated"))
            and set(audit["files"]) == set(helper["files"])
            and all(audit["files"][name]["historical_input"] == row["historical_input"]
                    for name, row in helper["files"].items())
            and all(audit["files"][name] == helper["files"][name]
                    for name in ("src/mcp/mod.rs", "src/mcp/server.rs")),
            "audit input relation scope changed")
    closure_raw, _ = regular(source, CLOSURE_PRODUCT_MAP)
    require(pin(closure_raw) == CLOSURE_PRODUCT_MAP_PIN, "complete frozen closure input relation changed")
    closure = json.loads(closure_raw)
    require(closure["schema"] == audit["schema"]
            and closure["current_product_source_commit"] == CLOSURE_PRODUCT_COMMIT
            and closure["historical_input_commit"] == audit["historical_input_commit"]
            and closure["historical_admission_only"] is True
            and all(closure[name] is False for name in ("current_product_qualified", "current_workflow_qualified",
                                                       "historical_pass_relabelled", "production_activated"))
            and set(closure["files"]) == set(audit["files"])
            and all(closure["files"][name]["historical_input"] == row["historical_input"]
                    for name, row in audit["files"].items())
            and all(closure["files"][name] == audit["files"][name]
                    for name in ("src/mcp/mod.rs", "src/mcp/server.rs")),
            "closure input relation scope changed")
    complete_actual = {}
    for name in helper["files"]:
        current, mode = regular(source, name)
        complete_actual[name] = {**pin(current), "mode": mode}
    helper_frozen = all(complete_actual[name] == row["current"] for name, row in helper["files"].items())
    audit_frozen = all(complete_actual[name] == row["current"] for name, row in audit["files"].items())
    closure_frozen = all(complete_actual[name] == row["current"] for name, row in closure["files"].items())
    legacy_frozen = (all(complete_actual[name] == row["current"] for name, row in relation["files"].items())
                     and complete_actual["src/mcp/mod.rs"] == helper["files"]["src/mcp/mod.rs"]["historical_input"])
    retained = all(complete_actual[name] == row["historical_input"] for name, row in helper["files"].items())
    require(sum((closure_frozen, audit_frozen, helper_frozen, legacy_frozen, retained)) == 1,
            "production source tuple differs from complete frozen input relations")
    if closure_frozen:
        relation, raw = closure, closure_raw
    elif audit_frozen:
        relation, raw = audit, audit_raw
    elif helper_frozen:
        relation, raw = helper, helper_raw
    frozen = closure_frozen or audit_frozen or helper_frozen or legacy_frozen
    restored = {}
    actual = {name: complete_actual[name] for name in relation["files"]}
    for name, row in relation["files"].items():
        current, mode = regular(source, name)
        require({**pin(current), "mode": mode} == actual[name], "production source changed before inverse")
        previous = current
        if frozen:
            for edit in reversed(row["edits"]):
                before, after = edit["historical"].encode(), edit["current"].encode()
                require(after and previous.count(after) == edit["count"] and edit["count"] > 0,
                        "production complete inverse differs: " + name)
                previous = previous.replace(after, before)
        require({**pin(previous), "mode": mode} == row["historical_input"],
                "complete historical production input differs: " + name)
        replay = previous
        for edit in row["edits"]:
            before, after = edit["historical"].encode(), edit["current"].encode()
            require(before and replay.count(before) == edit["count"] and edit["count"] > 0,
                    "production complete forward relation differs: " + name)
            replay = replay.replace(before, after)
        require({**pin(replay), "mode": mode} == row["current"] and (not frozen or replay == current),
                "complete current production forward replay differs: " + name)
        restored[name] = previous
    return restored, {"relation": pin(raw),
                      "source_pair": "frozen-current-" + relation["current_product_source_commit"][:7]
                      if frozen else "retained-6a4b29a",
                      "current_product_source_commit": relation["current_product_source_commit"] if frozen
                      else relation["historical_input_commit"],
                      "relation_current_product_source_commit": relation["current_product_source_commit"],
                      "historical_input_commit": relation["historical_input_commit"],
                      "current_files": actual,
                      "complete_source_tuple": complete_actual,
                      "historical_input_files": {name: row["historical_input"] for name, row in relation["files"].items()},
                      "historical_admission_only": True, "current_product_qualified": False,
                      "historical_pass_relabelled": False, "production_activated": False}


def historical_catalog(source):
    """Supply the exact catalog and its controls to the historical source copy.

    Complete catalog/control pairs and their reversible edits are fixed here.
    The original historical reader, reference profile and restored runtime
    catalog remain unchanged; current production keeps the shared native one.
    """
    previous, previous_mode = regular(source, CATALOG_REFERENCE)
    require({**pin(previous), "mode": previous_mode} == CATALOG_REFERENCE_PIN,
            "complete historical catalog fixture changed")
    old = b"MCP, negotiated by existing hepta-runtime rmcp transport"
    new = b"MCP, negotiated by the native HIA JSON-RPC session owner"
    require(previous.count(old) == 1 and new not in previous,
            "historical catalog transport inverse changed")
    replay = previous.replace(old, new, 1)
    require({**pin(replay), "mode": previous_mode} == CATALOG_CURRENT_PIN,
            "complete current catalog forward relation changed")
    previous_tests, previous_tests_mode = regular(source, CATALOG_TESTS_REFERENCE)
    require({**pin(previous_tests), "mode": previous_tests_mode} == CATALOG_TESTS_REFERENCE_PIN,
            "complete historical catalog controls fixture changed")
    map_raw, map_mode = regular(source, CATALOG_PROFILE_MAP)
    require(pin(map_raw) == CATALOG_PROFILE_MAP_PIN and map_mode == 0o644,
            "complete frozen catalog profile relation changed")
    mapping = json.loads(map_raw)
    require(mapping["schema"] == "hepta.runtime.catalog-historical-input-relations.v1"
            and mapping["historical_admission_only"] is True
            and all(mapping[name] is False for name in ("current_product_qualified", "historical_pass_relabelled",
                                                        "production_activated"))
            and set(mapping["profiles"]) == {"current-native", "current-native-closure-1bd43bd"},
            "catalog profile relation scope changed")
    expected_old = {CATALOG: CATALOG_CURRENT_PIN, CATALOG_TESTS: CATALOG_TESTS_CURRENT_PIN}
    fixtures = {CATALOG: (previous, CATALOG_REFERENCE_PIN),
                CATALOG_TESTS: (previous_tests, CATALOG_TESTS_REFERENCE_PIN)}
    projected = {}
    for profile, row in mapping["profiles"].items():
        expected_commit = AUDIT_PRODUCT_COMMIT if profile == "current-native" else CLOSURE_PRODUCT_COMMIT
        require(row["source_commit"] == expected_commit and set(row["files"]) == set(fixtures),
                "catalog profile source tuple changed")
        projected[profile] = {}
        for name, (original, identity) in fixtures.items():
            record = row["files"][name]
            require(record["historical_input"] == identity
                    and (profile != "current-native" or record["current"] == expected_old[name]),
                    "catalog profile changed an original authority")
            forward = original
            for edit in record["edits"]:
                before, after = edit["historical"].encode(), edit["current"].encode()
                require(before and after and edit["count"] > 0 and forward.count(before) == edit["count"],
                        "catalog complete forward edit differs: " + name)
                forward = forward.replace(before, after)
            require({**pin(forward), "mode": identity["mode"]} == record["current"],
                    "catalog complete forward bytes differ: " + name)
            inverse = forward
            for edit in reversed(record["edits"]):
                before, after = edit["historical"].encode(), edit["current"].encode()
                require(inverse.count(after) == edit["count"], "catalog complete inverse edit differs: " + name)
                inverse = inverse.replace(after, before)
            require(inverse == original, "catalog complete inverse bytes differ: " + name)
            projected[profile][name] = forward
    current, mode = regular(source, CATALOG)
    actual = {**pin(current), "mode": mode}
    tests, tests_mode = regular(source, CATALOG_TESTS)
    actual_tests = {**pin(tests), "mode": tests_mode}
    profiles = [profile for profile, row in mapping["profiles"].items()
                if actual == row["files"][CATALOG]["current"]]
    retained = actual == CATALOG_REFERENCE_PIN
    require(len(profiles) + int(retained) == 1, "catalog source differs from exact frozen profiles")
    if retained:
        selected = "historical-reference-d022649"
        require(current == previous and tests == previous_tests and actual_tests == CATALOG_TESTS_REFERENCE_PIN,
                "catalog and control source tuple differs")
    else:
        selected = profiles[0]
        require(actual_tests == mapping["profiles"][selected]["files"][CATALOG_TESTS]["current"]
                and current == projected[selected][CATALOG] and tests == projected[selected][CATALOG_TESTS],
                "catalog and control source tuple differs")
    return {CATALOG: previous, CATALOG_TESTS: previous_tests}, {
        "schema": "hepta.runtime.catalog-historical-input-relation.v1",
        "source_profile": selected,
        "current_catalog": actual, "historical_input_catalog": CATALOG_REFERENCE_PIN,
        "reference_fixture": CATALOG_REFERENCE, "reference_commit": "d022649c64b48fb2a43263faf90103a9a8957b94",
        "current_contract_controls": actual_tests, "historical_contract_controls": CATALOG_TESTS_REFERENCE_PIN,
        "contract_controls_fixture": CATALOG_TESTS_REFERENCE,
        "contract_controls_reference_commit": "491884d89956953e6d1cc279d14c2794f6056669",
        "only_catalog_difference": None if retained else "/transport/protocol",
        "historical_admission_only": True, "current_product_qualified": False,
        "historical_pass_relabelled": False, "production_activated": False,
    }


def historical_native_graph(source):
    """Supply the complete inode graph to its unchanged historical reader.

    Admit the successor through its retained full source relation, then restore
    the old binding and builder in the private copy. An unknown native member,
    mixed SSH tuple, changed source, or mode remains a refusal. The current
    catalog member and SSH sources need their own native execution evidence.
    """
    if not (source / NATIVE_BINDING).exists():
        # Small scheduling controls have no public graph. The real historical
        # reader still requires its binding and cannot qualify this fixture.
        return {}, {}, {"source_profile": "no-native-source-binding",
                        "historical_admission_only": True, "current_product_qualified": False}
    binding, binding_mode = regular(source, NATIVE_BINDING)
    current_pin = pin(binding)
    public_profiles = [profile for profile in NATIVE_PUBLIC_PROFILES.values()
                       if current_pin == profile["binding"]]
    if public_profiles:
        require(len(public_profiles) == 1, "public source binding profile is ambiguous")
        public_profile = public_profiles[0]
        require(binding_mode == 0o644, "current public source binding mode changed")
        helper_raw, helper_mode = regular(source, NATIVE_PUBLIC_HELPER)
        map_raw, map_mode = regular(source, NATIVE_PUBLIC_MAP)
        require(pin(helper_raw) == public_profile["helper"] and helper_mode == 0o644
                and pin(map_raw) == public_profile["map"] and map_mode == 0o644,
                "complete reviewed public source relation changed")
        namespace = {"__name__": "hia_public_extension_historical_input",
                     "__file__": str(source / NATIVE_PUBLIC_HELPER)}
        exec(compile(helper_raw, namespace["__file__"], "exec", dont_inherit=True), namespace)
        require(namespace["bind_sources"](source) == binding,
                "complete public source binding replay differs")
        # The recursive call receives all 1,554 preceding source bytes in a
        # separate physical directory. Its unchanged reader still restores
        # the original 1,539/296 domain and admits the complete SSH tuple.
        return namespace["historical_projection"](source, historical_native_graph)
    successor = current_pin == NATIVE_BINDING_CURRENT_PIN
    retained = current_pin == NATIVE_BINDING_PRIOR_PIN
    require(successor != retained and binding_mode == 0o644,
            "native graph binding differs from the complete admitted profiles")
    profile_raw, profile_mode = regular(source, NATIVE_INODE_PROFILE)
    require(pin(profile_raw) == NATIVE_INODE_PROFILE_PIN and profile_mode == 0o644,
            "complete original inode profile changed")
    profile = json.loads(profile_raw)
    require(profile["current_binding"] == NATIVE_BINDING_PRIOR_PIN
            and profile["current_bound_sources"] == 1539
            and len(profile["current_native_sources"]) == 296
            and all(profile[key] is False for key in ("whole_runtime_replaced", "production_activated",
                    "old_stack_removal_qualified", "historical_pass_relabelled")),
            "original inode source boundary changed")
    restored = {}
    excluded = {}
    helper_identity = None
    if successor:
        helper_raw, helper_mode = regular(source, NATIVE_CATALOG_HELPER)
        require(pin(helper_raw) == NATIVE_CATALOG_HELPER_PIN and helper_mode == 0o644,
                "complete current catalog source relation changed")
        namespace = {"__name__": "hia_current_catalog_historical_input",
                     "__file__": str(source / NATIVE_CATALOG_HELPER)}
        exec(compile(helper_raw, namespace["__file__"], "exec", dont_inherit=True), namespace)
        require(namespace["bind_sources"](source) == binding,
                "complete current native source binding replay differs")
        helper_identity = {**pin(helper_raw), "mode": helper_mode}
        for name, expected in ((NATIVE_BINDING, NATIVE_BINDING_PRIOR_PIN),
                               (NATIVE_PRIOR_BUILDER, NATIVE_PRIOR_BUILDER_PIN)):
            raw, mode = regular(source, NATIVE_PRIOR_ROOT + name)
            require(pin(raw) == expected and mode == 0o644,
                    "complete retained public source fixture changed: " + name)
            restored[name] = raw
        raw, mode = regular(source, NATIVE_CATALOG_MEMBER)
        require(pin(raw) == NATIVE_CATALOG_MEMBER_PIN and mode == 0o644,
                "complete current catalog native member changed")
        excluded[NATIVE_CATALOG_MEMBER] = {**pin(raw), "mode": mode}
    prior = json.loads(restored.get(NATIVE_BINDING, binding))["sources"]
    require(len(prior) == 1539 and set(prior) == set(profile["current_bound_modes"]),
            "complete original public source and mode domains changed")
    if successor:
        current_sources = json.loads(binding)["sources"]
        for name in (set(current_sources) - set(prior)) | {NATIVE_PRIOR_BUILDER}:
            raw, mode = regular(source, name)
            require({key: pin(raw)[key] for key in ("bytes", "sha256")} == current_sources[name]
                    and mode == profile["current_bound_modes"].get(name, 0o644),
                    "complete successor source bytes or mode changed: " + name)
    for name, expected in prior.items():
        selected = NATIVE_PRIOR_ROOT + name if successor and name == NATIVE_PRIOR_BUILDER else name
        raw, mode = regular(source, selected)
        require({key: pin(raw)[key] for key in ("bytes", "sha256")} == expected
                and mode == profile["current_bound_modes"][name],
                "complete original public source bytes or mode changed: " + name)
    native_files = [path for path in (source / "native").rglob("*") if not path.is_dir()]
    native = {path.relative_to(source).as_posix() for path in native_files if path.suffix == ".hepta"}
    implementations = {path.relative_to(source).as_posix() for path in native_files
                       if path.suffix not in NATIVE_DATA_SUFFIXES}
    prior_native = set(profile["current_native_sources"])
    require(prior_native <= native, "original native source domain is incomplete")
    ssh_names = implementations - prior_native - set(excluded)
    domains = [name for name, rows in NATIVE_SSH_PROFILES.items() if set(rows) == ssh_names]
    require(domains, "complete current native domain has unknown or mixed members")
    ssh_actual = {}
    for name in sorted(ssh_names):
        raw, mode = regular(source, name)
        ssh_actual[name] = {**pin(raw), "mode": mode}
    matches = [name for name in domains if ssh_actual == {
        path: {**expected, "mode": 0o644} for path, expected in NATIVE_SSH_PROFILES[name].items()}]
    require(len(matches) == 1, "complete reviewed SSH native source tuple changed")
    ssh_profile = matches[0]
    excluded.update(ssh_actual)
    require(implementations == prior_native | set(excluded), "complete native source domain changed")
    return restored, excluded, {
        "schema": "hepta.runtime.native-graph-historical-input-relation.v1",
        "source_profile": "current-hia-catalog-v1" if successor else "retained-inode-public",
        "current_binding": {**current_pin, "mode": binding_mode},
        "historical_input_binding": {**NATIVE_BINDING_PRIOR_PIN, "mode": 0o644},
        "original_inode_profile": {**pin(profile_raw), "mode": profile_mode},
        "current_catalog_relation": helper_identity,
        "complete_prior_bound_sources": len(prior),
        "current_native_sources": len(native), "historical_input_native_sources": len(prior_native),
        "current_non_hia_implementation_sources": len(implementations - native),
        "historical_input_non_hia_implementation_sources": 0,
        "reviewed_ssh_source_profile": ssh_profile,
        "excluded_current_native_files": dict(sorted(excluded.items())),
        "restored_files": {name: {**pin(raw), "mode": 0o644} for name, raw in sorted(restored.items())},
        "complete_prior_source_bytes_and_modes_checked": True,
        "historical_admission_only": True, "current_product_qualified": False,
        "historical_pass_relabelled": False, "production_activated": False,
    }


def historical_migration_target(source):
    """Retain the old two-file reader input while checking the new main tuple."""
    present = [name for name in MIGRATION_PRIOR_PINS if (source / name).exists()]
    if not present:
        return {}, {"source_profile": "no-migration-target",
                    "historical_admission_only": True, "current_product_qualified": False}
    require(set(present) == set(MIGRATION_PRIOR_PINS), "migration target source pair is incomplete")
    restored, current, actual = {}, {}, {}
    for name, expected in MIGRATION_PRIOR_PINS.items():
        previous, old_mode = regular(source, MIGRATION_REFERENCE_ROOT + name)
        require(pin(previous) == expected and old_mode == 0o644,
                "complete original migration fixture changed: " + name)
        raw, mode = regular(source, name)
        current[name] = raw
        actual[name] = {**pin(raw), "mode": mode}
        restored[name] = previous
    successor = all(actual[name] == {**expected, "mode": 0o644}
                    for name, expected in MIGRATION_CURRENT_PINS.items())
    closure = all(actual[name] == {**expected, "mode": 0o644}
                  for name, expected in MIGRATION_CLOSURE_PINS.items())
    retained = all(actual[name] == {**expected, "mode": 0o644}
                   for name, expected in MIGRATION_PRIOR_PINS.items())
    host_processes = all(actual[name] == {**expected, "mode": 0o644}
                         for name, expected in MIGRATION_HOST_PROCESSES_PINS.items())
    current_public = all(actual[name] == {**expected, "mode": 0o644}
                         for name, expected in MIGRATION_CURRENT_PUBLIC_PINS.items())
    process_wait = all(actual[name] == {**expected, "mode": 0o644}
                           for name, expected in MIGRATION_PROCESS_WAIT_PINS.items())
    compact_dispatch = all(actual[name] == {**expected, "mode": 0o644}
                               for name, expected in MIGRATION_COMPACT_DISPATCH_PINS.items())
    require(sum((successor, closure, retained, host_processes, current_public, process_wait, compact_dispatch)) == 1,
            "migration source tuple differs from complete frozen profiles")
    if successor or closure or host_processes or current_public or process_wait or compact_dispatch:
        target = "native/migration_target.json"
        before, after = json.loads(restored[target]), json.loads(current[target])
        require(set(before) == set(after)
                and {key for key in before if before[key] != after[key]}
                == {"target_commit", "target_tree", "target_src_tree", "source_files"},
                "migration target relation changed beyond the reviewed main source")
        old_files = {row["path"]: row for row in before["source_files"]}
        new_files = {row["path"]: row for row in after["source_files"]}
        require(len(old_files) == len(new_files) == 476 and set(old_files) == set(new_files)
                and {name for name in old_files if old_files[name] != new_files[name]}
                == {"src/mcp/hia_provider.rs", "src/mcp/hia_provider_tests.rs",
                    "src/mcp/hia_scoped_proof_fixture.json"},
                "migration target complete source relation changed")
        migration = "native/migration.json"
        old_migration, new_migration = json.loads(restored[migration]), json.loads(current[migration])
        old_migration["migration_target"]["sha256"] = MIGRATION_CURRENT_PINS[target]["sha256"]
        if closure or host_processes or current_public or process_wait or compact_dispatch:
            # Source-registration annotations do not replace any production
            # handler. Admit only the exact observed tuple, and reconstruct
            # every original field before replaying the complete current JSON.
            annotations = {"source_registered", "source_registration", "status_domain"}
            require(set(new_migration) == set(old_migration) | {"current_source_registration"},
                    "migration source registration added an unknown top-level field")
            registration = new_migration["current_source_registration"]
            require(registration == ({
                "current_product_qualified": False, "declaration_count": 136,
                "identity": {"bytes": 18143,
                    "sha256": "5ac02cbd0eff3ebfc3fb1ab4699d6276adff6ce228c0c00bad755f14a88a118f"},
                "old_stack_removal_qualified": False, "production_activated": False,
                "source": "native/runtime_mcp_sources.json#source_registration",
                "source_registered_route_count": 35, "source_unregistered_route_count": 101,
                "whole_runtime_replaced": False} if closure else
                COMPACT_DISPATCH_SOURCE_REGISTRATION if compact_dispatch else
                PROCESS_WAIT_SOURCE_REGISTRATION if process_wait else
                CURRENT_PUBLIC_SOURCE_REGISTRATION if current_public else HOST_PROCESSES_SOURCE_REGISTRATION),
                "source registration annotation changed its exact unqualified scope")
            old_rows, new_rows = old_migration["legacy_tool_handlers"], new_migration["legacy_tool_handlers"]
            require(len(old_rows) == len(new_rows) == 125,
                    "complete historical handler annotation domain changed")
            for old, new in zip(old_rows, new_rows):
                require(set(new) == set(old) | annotations
                        and {key: new[key] for key in old} == old
                        and new["status_domain"] == "production_replacement"
                        and type(new["source_registered"]) is bool
                        and new["source_registered"] == (type(new["source_registration"]) is dict)
                        and old["status"] == "not_ported" and old["native_owner"] is None,
                        "source registration changed a historical production obligation")
                if new["source_registered"]:
                    require(new["source_registration"]["name"] == old["name"]
                            and new["source_registration"]["public_qualified"] is False,
                            "source annotation relabelled public qualification")
                else:
                    require(new["source_registration"] is None,
                            "unregistered handler has an unexpected source annotation")
            inverse = json.loads(current[migration])
            del inverse["current_source_registration"]
            for row in inverse["legacy_tool_handlers"]:
                for key in annotations:
                    del row[key]
            inverse["migration_target"]["sha256"] = MIGRATION_PRIOR_PINS[target]["sha256"]
            require((json.dumps(inverse, indent=2, sort_keys=True) + "\n").encode() == restored[migration],
                    "complete migration annotation inverse changed historical bytes")
            for old, new in zip(old_rows, new_rows):
                old.update({key: new[key] for key in annotations})
            old_migration["current_source_registration"] = registration
            require((json.dumps(old_migration, indent=2, sort_keys=True) + "\n").encode()
                    == current[migration], "complete migration annotation forward replay differs")
        require(new_migration == old_migration, "migration scope changed beyond the exact target digest")
    return restored, {
        "schema": "hepta.runtime.migration-historical-input-relation.v1",
        "source_profile": ("public-compact-dispatch-current-v1" if compact_dispatch else
                           "public-process-wait-current-v1" if process_wait else
                           "public-host-processes-current-v1" if current_public else
                           "public-host-processes-v1" if host_processes else
                           "runtime-closure-1bd43bd" if closure else
                           "main-0d64964" if successor else "retained-d3d75c3"),
        "current_files": actual,
        "historical_input_files": {name: {**expected, "mode": 0o644}
                                   for name, expected in MIGRATION_PRIOR_PINS.items()},
        "historical_admission_only": True, "current_product_qualified": False,
        "historical_pass_relabelled": False, "production_activated": False,
    }


def historical_runtime_references(source):
    """Preserve the unchanged reader's complete original 131-path authority.

    The three later provider/configuration sources have separately frozen
    preimages. Restore those only in the admission copy; the original reader
    still checks all 131 paths and performs its original final transformation.
    Current Rust and native product execution remain separate qualifications.
    """
    present = [name for name in RUNTIME_REFERENCE_PRIOR_PINS if (source / name).exists()]
    if not present:
        return {}, {"source_profile": "no-runtime-reference-inputs",
                    "historical_admission_only": True, "current_product_qualified": False}
    require(set(present) == set(RUNTIME_REFERENCE_PRIOR_PINS),
            "runtime reference source tuple is incomplete")
    profile_raw, profile_mode = regular(source, RUNTIME_REFERENCE_PROFILE)
    require(pin(profile_raw) == RUNTIME_REFERENCE_PROFILE_PIN and profile_mode == 0o644,
            "complete original runtime reference authority changed")
    profile = json.loads(profile_raw)
    require(profile["schema"] == "hepta.historical-public58.reference-source-profile.v1"
            and profile["complete_declared_source_count"] == 131,
            "complete original runtime reference domain changed")
    restored, actual = {}, {}
    for name, expected in RUNTIME_REFERENCE_PRIOR_PINS.items():
        required = profile["current_inputs"].get(name, profile["original_runtime_files"].get(name))
        require(required == expected, "original reference preimage differs from fixed authority: " + name)
        previous, previous_mode = regular(source, RUNTIME_REFERENCE_ROOT + name)
        require(pin(previous) == expected and previous_mode == 0o644,
                "complete original runtime reference fixture changed: " + name)
        raw, mode = regular(source, name)
        restored[name] = previous
        actual[name] = {**pin(raw), "mode": mode}
    mapping_raw, mapping_mode = regular(source, RUNTIME_REFERENCE_MAP)
    require(pin(mapping_raw) == RUNTIME_REFERENCE_MAP_PIN and mapping_mode == 0o644,
            "complete reviewed runtime reference relation changed")
    mapping = json.loads(mapping_raw)
    require(mapping["schema"] == "hepta.runtime.reference-historical-input-relations.v1"
            and mapping["current_source_commit"] == CLOSURE_PRODUCT_COMMIT
            and mapping["historical_admission_only"] is True
            and all(mapping[key] is False for key in (
                "current_product_qualified", "historical_pass_relabelled", "production_activated"))
            and set(mapping["profiles"]) == {
                "runtime-reference-pending-owner", "runtime-reference-closure-1bd43bd"},
            "runtime reference relation scope changed")
    admitted = {}
    for profile_name, profile in mapping["profiles"].items():
        require(profile["reference_root"] == RUNTIME_REFERENCE_ROOT
                and set(profile["files"]) == set(RUNTIME_REFERENCE_PRIOR_PINS),
                "complete runtime reference relation domain changed")
        for name, row in profile["files"].items():
            require(row["historical_input"] == {**RUNTIME_REFERENCE_PRIOR_PINS[name], "mode": 0o644}
                    and row["current"]["mode"] == 0o644,
                    "runtime reference relation endpoints changed: " + name)
            derived = restored[name].decode()
            for edit in row["edits"]:
                require(edit["count"] == 1 and edit["historical"] and edit["current"]
                        and derived.count(edit["historical"]) == 1,
                        "runtime reference forward anchor differs: " + name)
                derived = derived.replace(edit["historical"], edit["current"])
            require({**pin(derived.encode()), "mode": 0o644} == row["current"],
                    "complete runtime reference forward replay differs: " + name)
            inverse = derived
            for edit in reversed(row["edits"]):
                require(inverse.count(edit["current"]) == 1,
                        "runtime reference inverse anchor differs: " + name)
                inverse = inverse.replace(edit["current"], edit["historical"])
            require(inverse.encode() == restored[name],
                    "complete runtime reference inverse differs: " + name)
        admitted[profile_name] = {name: row["current"] for name, row in profile["files"].items()}
    require(admitted["runtime-reference-pending-owner"] == {
        name: {**expected, "mode": 0o644} for name, expected in RUNTIME_REFERENCE_CURRENT_PINS.items()},
        "preceding complete runtime reference tuple changed")
    matches = [name for name, expected in admitted.items() if actual == expected]
    retained = all(actual[name] == {**expected, "mode": 0o644}
                   for name, expected in RUNTIME_REFERENCE_PRIOR_PINS.items())
    require(len(matches) + int(retained) == 1,
            "runtime reference source tuple differs from complete frozen profiles")
    selected = ("retained-reference131" if retained else "current-pending-owner"
                if matches == ["runtime-reference-pending-owner"] else "current-closure-1bd43bd")
    return restored, {
        "schema": "hepta.runtime.reference131-historical-input-relation.v1",
        "source_profile": selected,
        "source_relation": {**pin(mapping_raw), "mode": mapping_mode},
        "original_reference_authority": {**pin(profile_raw), "mode": profile_mode},
        "complete_original_reference_domain": 131,
        "current_files": actual,
        "historical_input_files": {name: {**expected, "mode": 0o644}
                                   for name, expected in RUNTIME_REFERENCE_PRIOR_PINS.items()},
        "historical_admission_only": True, "current_product_qualified": False,
        "historical_pass_relabelled": False, "production_activated": False,
    }


def normalize_source(source, output, evidence):
    """Copy complete reviewed inputs for the unchanged historical readers."""
    source, output, evidence = source.absolute(), output.absolute(), evidence.absolute()
    require(source.resolve(strict=True) == source and source.is_dir(), "ordinary current source required")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(source)
            and not source.is_relative_to(output), "fresh independent historical-input root required")
    require(evidence.parent.resolve(strict=True) == evidence.parent and not evidence.exists()
            and not evidence.is_symlink() and not evidence.is_relative_to(source)
            and not evidence.is_relative_to(output), "fresh independent source evidence required")
    require(regular(source, SELF)[0] == Path(__file__).read_bytes(), "executing current launcher differs from source")
    workflows = historical_workflows(source)
    products, product_relation = historical_products(source)
    catalogs, catalog_relation = historical_catalog(source)
    native_graph, excluded, native_relation = historical_native_graph(source)
    migration, migration_relation = historical_migration_target(source)
    references, reference_relation = historical_runtime_references(source)
    restore = {**workflows, **products, **catalogs, **native_graph, **migration, **references}
    before = snapshot(source)
    require(all(before.get(name) == identity for name, identity in excluded.items()),
            "excluded current source changed before complete snapshot")
    expected = {name: identity for name, identity in before.items() if name not in excluded}
    for name, raw in restore.items():
        expected[name] = {**pin(raw), "mode": before[name]["mode"]}
    output.mkdir(mode=0o700)
    evidence.mkdir(mode=0o700)
    for name, identity in before.items():
        raw, mode = regular(source, name)
        require({**pin(raw), "mode": mode} == identity, "current source changed before copy: " + name)
        if name in excluded:
            continue
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(restore.get(name, raw))
        target.chmod(mode)
    require(snapshot(output) == expected, "complete historical-input source bytes or modes differ")
    require(snapshot(source) == before, "current source changed during historical-input mapping")
    require(historical_workflows(source) == workflows, "workflow inverse changed at terminal readback")
    require(historical_products(source) == (products, product_relation),
            "production input relation changed at terminal readback")
    require(historical_catalog(source) == (catalogs, catalog_relation),
            "catalog input relation changed at terminal readback")
    require(historical_native_graph(source) == (native_graph, excluded, native_relation),
            "native source relation changed at terminal readback")
    require(historical_migration_target(source) == (migration, migration_relation),
            "migration input relation changed at terminal readback")
    require(historical_runtime_references(source) == (references, reference_relation),
            "runtime reference input relation changed at terminal readback")
    write_json(evidence / "source-files.json", {"current_files": before, "historical_input_files": expected})
    receipt = {
        "schema": "hepta.runtime.native-preparation-source-map.v4",
        "status": "HISTORICAL_ADMISSION_INPUTS_MAPPED",
        "source": str(source), "historical_input": str(output),
        "current_launcher": before[SELF], "current_mapping": before[MAP],
        "current_workflows": {name: before[name] for name in workflows},
        "historical_workflows": {name: expected[name] for name in workflows},
        "product_input_relation": product_relation,
        "catalog_input_relation": catalog_relation,
        "native_graph_input_relation": native_relation,
        "migration_target_input_relation": migration_relation,
        "runtime_reference_input_relation": reference_relation,
        "source_inventory": pin((evidence / "source-files.json").read_bytes()),
        "source_files": len(before), "complete_input_and_output_bytes_and_modes_checked": True,
        "historical_admission_only": True, "current_workflow_qualified": False,
        "historical_pass_relabelled": False, "native_or_rust_executed": False,
    }
    write_json(evidence / "source-map.json", receipt)
    return receipt


def verify_source_map(source, historical_input, evidence):
    receipt = json.loads((evidence / "source-map.json").read_bytes())
    inventory_raw = (evidence / "source-files.json").read_bytes()
    require(receipt["schema"] == "hepta.runtime.native-preparation-source-map.v4"
            and receipt["status"] == "HISTORICAL_ADMISSION_INPUTS_MAPPED"
            and receipt["source"] == str(source) and receipt["historical_input"] == str(historical_input)
            and receipt["historical_admission_only"] is True
            and all(receipt[key] is False for key in ("current_workflow_qualified", "historical_pass_relabelled",
                                                     "native_or_rust_executed")), "source-map scope or identity differs")
    require(receipt["source_inventory"] == pin(inventory_raw), "source-map inventory bytes changed")
    inventory = json.loads(inventory_raw)
    current = snapshot(source)
    expected = dict(current)
    workflows = historical_workflows(source)
    products, product_relation = historical_products(source)
    catalogs, catalog_relation = historical_catalog(source)
    native_graph, excluded, native_relation = historical_native_graph(source)
    migration, migration_relation = historical_migration_target(source)
    references, reference_relation = historical_runtime_references(source)
    restore = {**workflows, **products, **catalogs, **native_graph, **migration, **references}
    require(all(current.get(name) == identity for name, identity in excluded.items()),
            "excluded current source identity changed")
    for name in excluded:
        del expected[name]
    for name, raw in restore.items():
        expected[name] = {**pin(raw), "mode": current[name]["mode"]}
    require(inventory == {"current_files": current, "historical_input_files": expected}
            and snapshot(historical_input) == expected, "source-map complete inventory changed")
    require(receipt["source_files"] == len(current) and receipt["current_launcher"] == current[SELF]
            and receipt["current_mapping"] == current[MAP]
            and receipt["current_workflows"] == {name: current[name] for name in workflows}
            and receipt["historical_workflows"] == {name: expected[name] for name in workflows}
            and receipt["product_input_relation"] == product_relation
            and receipt["catalog_input_relation"] == catalog_relation
            and receipt["native_graph_input_relation"] == native_relation
            and receipt["migration_target_input_relation"] == migration_relation
            and receipt["runtime_reference_input_relation"] == reference_relation,
            "source-map current identity changed")
    return receipt


def proc_table():
    result = {}
    for path in Path("/proc").iterdir():
        if not path.name.isdigit():
            continue
        try:
            raw = (path / "stat").read_text()
            tail = raw[raw.rfind(")") + 2:].split()
            result[int(path.name)] = {"ppid": int(tail[1]), "start_ticks": int(tail[19])}
        except (FileNotFoundError, ProcessLookupError):
            continue
    return result


class Owner:
    """Linux subreaper with pidfd-scoped cancellation, including new sessions."""

    def __init__(self):
        require(sys.platform == "linux" and hasattr(os, "pidfd_open")
                and hasattr(signal, "pidfd_send_signal"), "Linux pidfd process ownership is required")
        libc = ctypes.CDLL(None, use_errno=True)
        require(libc.prctl(36, 1, 0, 0, 0) == 0, "cannot enable child subreaper")
        self.processes = {}
        self.direct_pidfds = {}
        self.live = {}
        self.events = []
        self.interrupted = None
        self.observed_echild = False
        self.next_observation = 0.0
        self.handlers = {}
        for signum in (signal.SIGINT, signal.SIGTERM):
            self.handlers[signum] = signal.signal(signum, self.on_signal)

    def on_signal(self, signum, _frame):
        if self.interrupted is None:
            self.interrupted = signum
            self.events.append({"kind": "interrupted", "signal": signum, "at_ns": time.monotonic_ns()})

    def launch(self, name, command, evidence, *, cwd=None, env=None):
        require(not self.interrupted, "preparation interrupted before child launch")
        with (evidence / (name + ".stdout")).open("xb") as stdout, (evidence / (name + ".stderr")).open("xb") as stderr:
            child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                     start_new_session=True, cwd=cwd, env=env)
        self.processes[child.pid] = child
        # This direct child cannot be reaped or have its PID reused before our
        # first tick. Hold its kernel identity even if /proc observation fails.
        self.direct_pidfds[child.pid] = os.pidfd_open(child.pid)
        self.observed_echild = False
        self.events.append({"kind": "started", "name": name, "pid": child.pid, "command": list(command),
                            "at_ns": time.monotonic_ns()})
        return child

    def observe(self):
        table = proc_table()
        owned = {os.getpid()}
        while True:
            more = {pid for pid, row in table.items() if row["ppid"] in owned} - owned
            if not more:
                break
            owned.update(more)
        owned.discard(os.getpid())
        for key, descriptor in list(self.live.items()):
            if key[0] not in table or table[key[0]]["start_ticks"] != key[1]:
                os.close(descriptor)
                del self.live[key]
        for pid in owned:
            key = (pid, table[pid]["start_ticks"])
            if key in self.live:
                continue
            descriptor = None
            try:
                descriptor = os.pidfd_open(pid)
                raw = (Path("/proc") / str(pid) / "stat").read_text()
                start = int(raw[raw.rfind(")") + 2:].split()[19])
                if start != key[1]:
                    os.close(descriptor)
                    continue
                self.live[key] = descriptor
            except (FileNotFoundError, ProcessLookupError):
                if descriptor is not None:
                    # A pidfd opened immediately before process exit still belongs
                    # to that process; close it without targeting a reused PID.
                    if descriptor not in self.live.values():
                        os.close(descriptor)
        return owned

    def reap(self):
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                self.observed_echild = True
                return
            if pid == 0:
                self.observed_echild = False
                return
            code = os.waitstatus_to_exitcode(status)
            if pid in self.processes:
                self.processes[pid].returncode = code
            self.events.append({"kind": "reaped", "pid": pid, "returncode": code,
                                "at_ns": time.monotonic_ns()})

    def tick(self):
        self.reap()
        if time.monotonic() >= self.next_observation:
            self.observe()
            self.next_observation = time.monotonic() + 0.2

    def cleanup(self):
        started = time.monotonic()
        errors = []
        sent = set()
        remaining = None
        def failed(error):
            message = type(error).__name__ + ": " + str(error)
            if message not in errors:
                errors.append(message)
        while time.monotonic() - started < 3:
            try:
                self.reap()
            except BaseException as error:
                failed(error)
            if self.observed_echild:
                break
            try:
                remaining = sorted(self.observe())
            except BaseException as error:
                failed(error)
                remaining = None
            signum = signal.SIGTERM if time.monotonic() - started < 0.25 else signal.SIGKILL
            known = {(pid, None): fd for pid, fd in self.direct_pidfds.items()}
            known.update(self.live)
            for key, descriptor in list(known.items()):
                if (key, signum) in sent:
                    continue
                try:
                    signal.pidfd_send_signal(descriptor, signum)
                    sent.add((key, signum))
                    self.events.append({"kind": "cleanup_signal", "pid": key[0], "start_ticks": key[1],
                                        "signal": signum, "at_ns": time.monotonic_ns()})
                except ProcessLookupError:
                    pass
                except OSError as error:
                    failed(error)
            time.sleep(0.02)
        try:
            self.reap()
        except BaseException as error:
            failed(error)
        try:
            remaining = sorted(self.observe())
        except BaseException as error:
            failed(error)
            remaining = None
        return {"complete": self.observed_echild and not errors, "observed_echild": self.observed_echild,
                "elapsed_seconds": time.monotonic() - started, "cleanup_seconds": 3,
                "remaining_children": remaining, "errors": errors}

    def close(self):
        try:
            for descriptor in (*self.live.values(), *self.direct_pidfds.values()):
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            self.live.clear()
            self.direct_pidfds.clear()
        finally:
            for signum, handler in self.handlers.items():
                signal.signal(signum, handler)


def cold_owner_ready(output):
    """A scheduling barrier only; the unchanged producer still validates cold."""
    report_path = output / "compiler-cold.json"
    owner_path = output / "compiler-cold.cold/process-owner.json"
    try:
        raw, _ = regular(output, report_path.name)
        owner_raw, _ = regular(output, "compiler-cold.cold/process-owner.json")
        report, owner = json.loads(raw), json.loads(owner_raw)
    except (FileNotFoundError, json.JSONDecodeError):
        return None
    embedded = report.get("process_owner", {})
    cleanup = owner.get("cleanup", {})
    if not (report.get("status") == "COLD_SELFHOST_REPLAY_PASS" and report.get("returncode") == 0
            and report.get("qualification_wall_limit_seconds") == 180
            and report.get("cleanup_wall_limit_seconds") == 3
            and embedded.get("receipt_sha256") == hashlib.sha256(owner_raw).hexdigest()
            and embedded.get("supervisor_returncode") == 0
            and {k: v for k, v in embedded.items() if k not in ("receipt_sha256", "supervisor_returncode")} == owner
            and owner.get("schema") == "hepta.hia.selfhost-process-owner.v1"
            and owner.get("status") == "OWNED_PROCESS_COMPLETED" and owner.get("returncode") == 0
            and owner.get("qualification_seconds") == 180 and owner.get("cleanup_seconds") == 3
            and owner.get("subreaper_enabled") is True and owner.get("exit_observed_before_deadline") is True
            and owner.get("timed_out") is False and owner.get("event_overflow") is False
            and owner.get("interrupted_signals") == []
            and all(cleanup.get(key) is True for key in ("attempted", "complete", "leader_reaped", "observed_echild"))
            and cleanup.get("deadline_exceeded") is False and cleanup.get("remaining_direct_children") == []
            and cleanup.get("errors") == []):
        return None
    return {"report": pin(raw), "owner": pin(owner_raw), "observed_at_ns": time.monotonic_ns()}


def supervise(prepare_command, guards, barrier, evidence, metadata, *, source_transport=None):
    """Run every guard serially after cold cleanup, overlapping image construction."""
    evidence.mkdir(mode=0o700, parents=False, exist_ok=False)
    owner = Owner()
    result = {"schema": "hepta.runtime.native-preparation.v1", "status": "RUNNING", **metadata,
              "prepare_command": list(prepare_command), "guards": [], "cold_barrier": None,
              "source_transport": None,
              "historical_pass_relabelled": False, "started_at_ns": time.monotonic_ns()}
    current = None
    prepare = None
    transport = None
    error = None
    try:
        prepare = owner.launch("prepare", prepare_command, evidence)
        next_guard = 0
        while True:
            owner.tick()
            if owner.interrupted:
                raise InterruptedError("current preparation was cancelled")
            if result["cold_barrier"] is None:
                result["cold_barrier"] = barrier()
            # If the producer has failed, the original controls still run in
            # sequence for complete diagnostics. Success never follows this path.
            if result["cold_barrier"] is None and prepare.returncode is not None and next_guard == 0:
                result["failed_producer_cleanup"] = owner.cleanup()
                require(result["failed_producer_cleanup"]["complete"],
                        "failed producer still owns descendants before source controls")
            may_check = result["cold_barrier"] is not None or prepare.returncode is not None
            if current is not None and current.returncode is not None:
                result["guards"][-1]["returncode"] = current.returncode
                result["guards"][-1]["finished_at_ns"] = time.monotonic_ns()
                current = None
            if may_check and current is None and next_guard < len(guards):
                name, command = guards[next_guard]
                current = owner.launch("control-" + str(next_guard + 1), command, evidence)
                result["guards"].append({"name": name, "command": list(command), "pid": current.pid,
                                          "started_at_ns": time.monotonic_ns(), "returncode": None})
                next_guard += 1
            controls_done = current is None and next_guard == len(guards)
            if (source_transport is not None and transport is None and controls_done
                    and result["cold_barrier"] is not None
                    and all(row["returncode"] == 0 for row in result["guards"])
                    and prepare.returncode in (None, 0)):
                transport = owner.launch("source-transport", source_transport, evidence)
                result["source_transport"] = {"command": list(source_transport), "pid": transport.pid,
                    "started_at_ns": time.monotonic_ns(), "returncode": None}
            if transport is not None and transport.returncode is not None and result["source_transport"]["returncode"] is None:
                result["source_transport"].update(returncode=transport.returncode, finished_at_ns=time.monotonic_ns())
            transport_done = source_transport is None or (transport is not None and transport.returncode is not None)
            producer_failed = prepare.returncode not in (None, 0) or any(row["returncode"] not in (None, 0) for row in result["guards"])
            missing_cold = prepare.returncode is not None and result["cold_barrier"] is None
            if prepare.returncode is not None and controls_done and (transport_done or producer_failed or missing_cold):
                break
            time.sleep(0.02)
        require(result["cold_barrier"] is not None, "original complete cold owner did not pass")
        require(prepare.returncode == 0, "original native preparation failed")
        require(all(row["returncode"] == 0 for row in result["guards"]), "original source controls failed")
        require(source_transport is None or (transport is not None and transport.returncode == 0),
                "complete source transport packing failed")
        require(owner.observed_echild, "preparation left an owned descendant after command completion")
    except BaseException as caught:
        error = caught
        result["error"] = {"type": type(caught).__name__, "message": str(caught)}
    finally:
        try:
            result["cleanup"] = owner.cleanup()
            result["interrupted_signal"] = owner.interrupted
            result["prepare_returncode"] = prepare.returncode if prepare else None
            result["events"] = owner.events
            result["finished_at_ns"] = time.monotonic_ns()
            result["status"] = "CURRENT_PREPARATION_PASS" if error is None and result["cleanup"]["complete"] else "FAIL"
            write_json(evidence / "preparation-result.json", result)
        finally:
            owner.close()
    if result["interrupted_signal"]:
        return 128 + result["interrupted_signal"]
    return 0 if result["status"] == "CURRENT_PREPARATION_PASS" else 1


def mapped_paths(output):
    return output.with_name(output.name + ".preparation-input"), output.with_name(output.name + ".preparation-evidence")


def historical_reader_failure(evidence, returncode):
    """Expose the retained failure in CI while keeping its complete raw bytes."""
    path = evidence / "historical-reader.stderr"
    raw, _ = regular(evidence, path.name)
    limit = 16 * 1024
    tail = raw[-limit:]
    summary = ("unchanged historical reader failed with exit " + str(returncode)
               + "; complete stderr retained at " + str(path)
               + " (" + str(len(raw)) + " bytes, SHA256 " + pin(raw)["sha256"] + ")")
    if len(raw) > limit:
        summary += "; showing the final " + str(limit) + " bytes"
    return summary + "\n" + tail.decode("utf-8", errors="replace")


def materialize(args):
    source, output = args.source.absolute(), args.output.absolute()
    historical_input, evidence = mapped_paths(output)
    receipt = normalize_source(source, historical_input, evidence)
    script = "materialize.py" if args.action == "materialize" else "workflow_source_projection.py"
    command = [sys.executable, "-I", "-B", str(historical_input / PREFIX / script),
               "--source", str(historical_input), "--output", str(output)]
    owner = Owner()
    child = None
    error = None
    try:
        child = owner.launch("historical-reader", command, evidence)
        while child.returncode is None:
            owner.tick()
            if owner.interrupted:
                raise InterruptedError("historical input materialization was cancelled")
            time.sleep(0.02)
        if child.returncode != 0:
            raise ValueError(historical_reader_failure(evidence, child.returncode))
        require(owner.observed_echild, "historical reader left an owned descendant")
        verify_source_map(source, historical_input, evidence)
    except BaseException as caught:
        error = caught
    finally:
        try:
            cleanup = owner.cleanup()
            write_json(evidence / "historical-reader-result.json", {
                "command": command, "returncode": child.returncode if child else None,
                "cleanup": cleanup, "interrupted_signal": owner.interrupted, "events": owner.events,
                "status": "PASS" if error is None and cleanup["complete"] else "FAIL",
                "current_workflow_qualified": False, "historical_pass_relabelled": False,
                "error": str(error) if error else None,
            })
            interrupted = owner.interrupted
        finally:
            owner.close()
    if interrupted:
        return 128 + interrupted
    require(error is None and cleanup["complete"], "historical materialization failed: " + str(error))
    value = json.loads((evidence / "historical-reader.stdout").read_bytes())
    value["current_preparation_historical_input_mapping"] = receipt
    print(json.dumps(value, sort_keys=True))
    return 0


def prepare(args):
    source, qualification = args.source.absolute(), args.qualification_source.absolute()
    historical_input, source_evidence = mapped_paths(qualification)
    source_map = verify_source_map(source, historical_input, source_evidence)
    head = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"], check=True,
                          stdout=subprocess.PIPE, text=True).stdout.strip()
    command = [sys.executable, "-I", "-B", str(qualification / "scripts/hia_native_pipeline.py"), "prepare",
               "--hepta", str(args.hepta.absolute()), "--output", str(args.output.absolute()),
               "--invocation", args.invocation, "--github-output", str(args.github_output.absolute())]
    guards = [(name, [sys.executable, "-I", "-B", str(
        (historical_input if name == "test_public_routes_projection.py" else qualification)
        / "tests/hia_native" / name)]) for name in CONTROL_NAMES]
    metadata = {"current_source_head": head, "invocation": args.invocation,
                "current_launcher": source_map["current_launcher"],
                "current_workflows": source_map["current_workflows"],
                "historical_input_mapping": pin((source_evidence / "source-map.json").read_bytes()),
                "qualification_source": str(qualification),
                "cold_original_seconds": 180, "cold_original_cleanup_seconds": 3,
                "current_workflow_qualified_by_source_mapping": False}
    transport_command = [sys.executable, "-I", "-B", str(source / ".github/scripts/hia_native_prepare_transport.py"),
                         "pack", "--source", str(source), "--qualification-source", str(qualification),
                         "--output", str(args.source_transport.absolute())]
    code = supervise(command, guards, lambda: cold_owner_ready(args.output.absolute()),
                     args.evidence.absolute(), metadata, source_transport=transport_command)
    if code == 0:
        try:
            verify_source_map(source, historical_input, source_evidence)
            terminal_head = subprocess.run(["git", "-C", str(source), "rev-parse", "HEAD"], check=True,
                                           stdout=subprocess.PIPE, text=True).stdout.strip()
            require(terminal_head == head, "current source HEAD changed during preparation")
            import importlib.util
            path = source / ".github/scripts/hia_native_prepare_transport.py"
            spec = importlib.util.spec_from_file_location("hia_prepared_source_transport", path)
            transport = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(transport)
            transport.seal(args, sys.modules[__name__], head)
        except BaseException as error:
            receipt = json.loads((args.evidence / "preparation-result.json").read_bytes())
            receipt.update(status="FAIL", terminal_source_error=str(error))
            write_json(args.evidence / "preparation-result.json", receipt, exclusive=False)
            code = 1
    print(json.dumps({"status": "PASS" if code == 0 else "FAIL", "returncode": code,
                      "current_source_head": head, "evidence": str(args.evidence)}, sort_keys=True))
    return code


def main():
    require(sys.flags.isolated == 1 and sys.flags.optimize == 0 and sys.dont_write_bytecode,
            "current preparation requires -I -B and enabled assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("materialize", "retained"):
        command = commands.add_parser(name)
        command.add_argument("--source", type=Path, required=True)
        command.add_argument("--output", type=Path, required=True)
    command = commands.add_parser("prepare")
    for option in ("source", "qualification-source", "hepta", "output", "evidence", "github-output", "source-transport"):
        command.add_argument("--" + option, type=Path, required=True)
    command.add_argument("--invocation", required=True)
    args = parser.parse_args()
    return prepare(args) if args.action == "prepare" else materialize(args)


def _main_capture_regular(root, name, expected_mode=None):
    import os
    import stat
    relative = Path(name)
    require(not relative.is_absolute() and ".." not in relative.parts,
            "ordinary relative source path required")
    path = root / relative
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode),
            "ordinary source file required: " + str(name))
    require(expected_mode is None or stat.S_IMODE(before.st_mode) == expected_mode,
            "ordinary main source mode differs: " + str(name))
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    stamp = tuple(getattr(before, key) for key in fields)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        opened = os.fstat(descriptor)
        require(stat.S_ISREG(opened.st_mode)
                and stamp == tuple(getattr(opened, key) for key in fields),
                "main source changed before descriptor capture: " + str(name))
        chunks, size = [], 0
        while size <= before.st_size:
            chunk = os.read(descriptor, min(1 << 20, before.st_size + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        raw = b"".join(chunks)
        after, selected = os.fstat(descriptor), path.lstat()
        require(len(raw) == before.st_size
                and stamp == tuple(getattr(after, key) for key in fields)
                and stamp == tuple(getattr(selected, key) for key in fields),
                "main source changed while read: " + str(name))
    finally:
        os.close(descriptor)
    return raw, stat.S_IMODE(before.st_mode)


regular = _main_capture_regular


def _main_runtime_reader(source):
    import types
    source = Path(source).resolve(strict=True)
    relation_path = "authoring/main_runtime_composition/rust_inputs.json"
    if not (source / relation_path).exists():
        return None
    relation_raw, relation_mode = regular(source, relation_path)
    require(pin(relation_raw) == {'bytes': 25882, 'sha256': 'f80e364b55c39bb115eeb21654c96e867525413d23499d605118e1b886316ee9', 'git_blob': '7f8fe502e237ef936180f30a07e6b369fed2491a'} and relation_mode == 0o644,
            "complete fixed main Rust source relation differs")
    name = "authoring/main_runtime_composition/read_relation.py"
    raw, mode = regular(source, name)
    require(pin(raw) == {'bytes': 10182, 'git_blob': 'bb9928160cc4abf3ef69d84d4520415000e62ee6', 'sha256': '2496666eb92281cf502605debbb9164df8a247c9fa3487a396e0a9a2991e79af'} and mode == 0o644,
            "complete fixed main Rust reader differs")
    owner = types.ModuleType("main_runtime_rust_relation")
    owner.__file__ = str(source / name)
    exec(compile(raw, owner.__file__, "exec", dont_inherit=True), owner.__dict__)
    return owner


_main_previous_products = historical_products
_main_previous_references = historical_runtime_references


def historical_products(source):
    owner = _main_runtime_reader(source)
    return (_main_previous_products(source) if owner is None else owner.historical(
        source, "production", {'bytes': 25882, 'sha256': 'f80e364b55c39bb115eeb21654c96e867525413d23499d605118e1b886316ee9', 'git_blob': '7f8fe502e237ef936180f30a07e6b369fed2491a'}, _main_previous_products))


def historical_runtime_references(source):
    owner = _main_runtime_reader(source)
    return (_main_previous_references(source) if owner is None else owner.historical(
        source, "reference", {'bytes': 25882, 'sha256': 'f80e364b55c39bb115eeb21654c96e867525413d23499d605118e1b886316ee9', 'git_blob': '7f8fe502e237ef936180f30a07e6b369fed2491a'}, _main_previous_references))


def main_runtime_fixture_root(source, kind):
    owner = _main_runtime_reader(source)
    return (Path(source) if owner is None else owner.fixture_root(source, kind, {'bytes': 25882, 'sha256': 'f80e364b55c39bb115eeb21654c96e867525413d23499d605118e1b886316ee9', 'git_blob': '7f8fe502e237ef936180f30a07e6b369fed2491a'}))


if __name__ == "__main__":
    raise SystemExit(main())
