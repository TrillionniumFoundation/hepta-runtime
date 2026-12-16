"""Read-only statistics of the already completed 31 batches. No value recurrence."""
WORLD_ORDER=tuple(f"{s}_{i:02d}" for s in ("iid","ood") for i in range(16))
LAWS=("learned","independent")
BATCHES=31
CASE_FILES=1984
TOTAL_STATES=15066
MAX_INPUT_BYTES=18_200_000
MAX_FILE_BYTES=1024*1024
MAX_GZIP_LOGICAL_BYTES=40*1024*1024
MAX_GZIP_LOGICAL_TOTAL=1024*1024*1024
MAX_OUTPUT_FILE=16*1024*1024
MAX_OUTPUT_TOTAL=64*1024*1024
MAX_OUTPUT_FILES=128
MAX_FRACTION_CHARS=32768
FREE_OUTPUT_BYTES=128*1024*1024
THREAD_KEYS=("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS",
             "NUMEXPR_NUM_THREADS","VECLIB_MAXIMUM_THREADS","BLIS_NUM_THREADS")
RESOURCES={"AS":512*1024*1024,"CPU":29,"CPU_hard":30,"analysis":45,"alarm":50,
           "owner_wait":55,"owner_reap":5,"owner_complete":60,"outer":90,
           "FSIZE":16*1024*1024}
ZERO=("new_DP","model_calls","solver_calls","native_calls","candidate_writes",
      "weight_edits","original_graph_decodes","captured_t4_decodes",
      "new_RNE_calls","new_worlds","new_seeds")
