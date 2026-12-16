"""One finite joint-bias attempt; explicit accounting, no model search loop."""
WORLD_ORDER=tuple(f"{split}_{i:02d}" for split in ("iid","ood") for i in range(16))
LAWS=("learned","independent")
TOTAL_STATES=15066
MAX_SLOTS=12
MAX_CANDIDATES=12
MAX_PREDICT=TOTAL_STATES*(1+MAX_CANDIDATES)
MAX_VALUE_PASSES=64*MAX_CANDIDATES
MAX_VALUE_UPDATES=2*TOTAL_STATES*MAX_CANDIDATES
MAX_RISK_PASSES=64*MAX_CANDIDATES
MAX_RISK_TERMS=96000000
MAX_CAPTURED_RNE=3*TOTAL_STATES*MAX_CANDIDATES
MAX_ROOT_MIXTURE_TERMS=4*16*1458*(1+MAX_CANDIDATES)
PHASE_LIMITS={
 "QUALIFY":dict(memory_bytes=256*1024**2,CPU_seconds=10,science_seconds=12,
                alarm_seconds=15,owner_wait_seconds=18,owner_reap_seconds=2),
 "VALIDATE":dict(memory_bytes=2*1024**3,CPU_seconds=300,science_seconds=330,
                 alarm_seconds=345,owner_wait_seconds=355,owner_reap_seconds=5),
}
OUTPUT_FREE_BYTES=640*1024**2
OUTPUT_FILE_BYTES=32*1024**2
OUTPUT_PHASE_BYTES=512*1024**2
QUALIFICATION_CHECKS=20
