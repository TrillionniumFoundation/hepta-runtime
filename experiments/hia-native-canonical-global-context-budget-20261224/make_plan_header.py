from pathlib import Path
import hashlib,json,sys
p,o=map(Path,sys.argv[1:3]);m=json.loads(p.read_bytes());names=m['source_names'];assert len(set(m['selection'].values()))<=m['profile_budget']==2
rows=['/* Frozen prior calibration, '+hashlib.sha256(p.read_bytes()).hexdigest()+' */','static const struct {const char*name;int arm;} plan[] = {']
for k,v in sorted(m['selection'].items()):assert k.isalpha();rows.append(' {"'+k+'",'+str(names.index(v))+'},')
rows.append('};\n');o.write_text('\n'.join(rows))
