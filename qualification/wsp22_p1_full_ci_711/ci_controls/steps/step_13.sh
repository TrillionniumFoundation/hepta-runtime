set -euo pipefail
/usr/bin/python3 -B tests/dc_readonly_inventory_collector_tests.py
/usr/bin/python3 -B tests/chatgpt_bridge_stdio_tests.py
/usr/bin/python3 -B tests/chatgpt_bridge_http_tests.py
/usr/bin/python3 -B tests/search_worker_tests.py
/usr/bin/python3 -B tests/tunnel_client_patch_tests.py
/usr/bin/python3 -B tests/tunnel_deployment_config_tests.py
/usr/bin/python3 -B tests/runtime_http_probe_tests.py
