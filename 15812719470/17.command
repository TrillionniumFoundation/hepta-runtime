set -euo pipefail
/usr/bin/python3 -B -m unittest discover -s tests -p 'rea_*tests.py' -v
