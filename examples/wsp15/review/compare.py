"""Compare the corrected paired preview with the old independent observer."""
from pathlib import Path
import sys,json
ref=json.loads((Path(__file__).resolve().parent/'bounds.json').read_bytes())
data=Path(sys.argv[1]).read_text()
cells=[list(map(int,x.split()[2:])) for x in data.splitlines() if x.strip().startswith('cell dev ')]
assert 'receipt None swaps 8 original_ok true' in data and len(cells)==120 and 'cell later' not in data
for n,(j,q,k) in enumerate(cells):
    p=ref['pairs'][n//24]['raw' if j<12 else 'v8']
    assert j==n%24 and q==p['lower_sum_q32'][j%12]//105 and k==p['unknown'][j%12]
print([min((cells[n*24+i][1]-cells[i][1])/2**32 for i in range(24)) for n in range(1,5)])
