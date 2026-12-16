"""Frozen bound-only run: all counts are maxima, never promises of completion."""
TOTAL_STATES=15066
WORLD_ORDER=tuple(f"{s}_{i:02d}" for s in ("iid","ood") for i in range(16))
LAWS=("learned","independent")
MAX_ROLE_BYTES=16*1024*1024
MAX_SOURCE_BYTES=1024*1024
OUTPUT_FILE_BYTES=16*1024*1024
OUTPUT_TOTAL_BYTES=256*1024*1024
OUTPUT_FILES=4096
FREE_OUTPUT_BYTES=512*1024*1024
MAX_BATCHES=31
MAX_NODES=63
OWNER_WAIT_SECONDS=295
OWNER_REAP_SECONDS=5
THREAD_KEYS=("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS",
             "NUMEXPR_NUM_THREADS","VECLIB_MAXIMUM_THREADS","BLIS_NUM_THREADS")
RESOURCES={"AS":512*1024*1024,"CPU":240,"CPU_hard":241,"science":270,
           "graceful_CPU_stop":230,"alarm":285,"owner_wait":295,
           "owner_reap":5,"owner_complete":300,"outer":360,
           "FSIZE":16*1024*1024}
EXTRA_CAPS={"possible_state_intents":467046,"possible_state_completed":467046,
            "possible_RNE_intent_upper":2802276,"possible_RNE_completed":2802276,
            "upper_verifier_rows":934092,"upper_verifier_inequalities":3514594,
            "upper_verifier_edge_products":1007066,"batches_started":31,
            "batches_committed":31,"integer_splits":31,"coverage_checks":32}
ZERO=("model_forward_calls","represent_calls","H_capture_calls","matrix_products",
      "solver_calls","native_calls","candidate_writes","parameter_edits","new_worlds",
      "new_seeds","training_steps","new_risk_DP","new_baseline_DP","new_incumbent_DP")
