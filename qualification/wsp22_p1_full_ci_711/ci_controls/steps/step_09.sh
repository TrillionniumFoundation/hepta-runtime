set -euo pipefail
/usr/bin/python3 -B tests/rea_compatibility_ledger_tests.py -v
/usr/bin/python3 -B scripts/rea_compatibility_ledger.py check-mapping
