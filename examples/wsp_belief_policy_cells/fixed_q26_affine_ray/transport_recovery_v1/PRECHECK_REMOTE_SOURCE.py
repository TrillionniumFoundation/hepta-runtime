import hashlib,json,os,stat
from pathlib import Path
specs=[["mother","/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/research/fit53_historical/value_edit/inputs/fit_53_A.json.gz",162370,"f08c9cf21a819ab3b666447533caa3cfbc022a3da2da4ea11df07d8268513edd"],["Q26","/home/qian-qi/wsp27_warmstart_20261214_5177_v1/CANDIDATE.json.gz",162369,"ebbf0dab626ac7d44b75618e49f6df297dc3327fd9ac32286a9c9bd59e527385"],["snapshot","/home/qian-qi/wsp30_platform_identity_20261214_5177_v1/run_v1/wsp30_platform_identity_evidence.zip",440923,"3e1e137a721d33c6344adcfc4c0332413573eb8d8e7b7647983d771d399e193f"],["Q26_cache","/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/wsp32_c543b3ae_science_attempt_v1/wsp32_snapshot_margin_evidence_private.zip",606632,"7d9aae3a76dea737754afde821223a12139b55b71aa7da8bbbee1f42ba63464a"],["four_arm","/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery/q26_b35_four_arm_science_attempt_v3/four_arm_evidence_private.zip",1188391,"0f4689f1439092e2f9da1ee3f83f044c9b7488e41998c221bc57879cd47f87e2"]]
base=Path('/home/qian-qi/qvi_readout_20261214_5177_v1/native_recovery')
def identity(p):
 try:
  s=p.lstat();return dict(exists=True,device=s.st_dev,inode=s.st_ino,mode=stat.S_IFMT(s.st_mode),links=s.st_nlink)
 except FileNotFoundError:return dict(exists=False)
report=dict(schema='pre-recovery-retained-inputs-and-shared-gate-v1',parent_before=identity(base),paths={n:identity(base/n) for n in ('belief_policy_cells_science_attempt_v1','belief_policy_cells_source_v1')},inputs={})
for name,path,size,wanted in specs:
 fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
 try:
  before=os.fstat(fd);h=hashlib.sha256();count=0
  if not stat.S_ISREG(before.st_mode):raise ValueError('regular input')
  while True:
   b=os.read(fd,65536)
   if not b:break
   h.update(b);count+=len(b)
  after=os.fstat(fd)
  if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns):raise ValueError('input changed while read')
  report['inputs'][name]=dict(path=path,bytes=count,sha256=h.hexdigest(),expected_identity_matches=(count==size and h.hexdigest()==wanted),device=before.st_dev,inode=before.st_ino)
 finally:os.close(fd)
report.update(parent_after=identity(base),arrays_decoded=0,model_or_LP_or_DP_calls=0,mutation_calls=0,claim_created=False,stable_parent_no_external_deletion_is_assumption_not_proved_by_two_stats=True)
print(json.dumps(report,sort_keys=True),flush=True)
