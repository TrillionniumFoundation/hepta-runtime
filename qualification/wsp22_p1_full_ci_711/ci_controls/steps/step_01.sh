set -euo pipefail
/usr/bin/python3 -B -m unittest discover -s scripts -p 'test_runtime_ci_contract.py' -v
/usr/bin/python3 -B -m unittest discover -s scripts -p 'test_source_byte_boundary.py' -v
/usr/bin/python3 -B -m unittest discover -s scripts -p 'test_qualification_path_fence.py' -v
/usr/bin/python3 -B -m unittest discover -s scripts -p 'test_local_qualification.py' -v
/usr/bin/python3 -B tests/hia_mcp_catalog_tests.py -v
