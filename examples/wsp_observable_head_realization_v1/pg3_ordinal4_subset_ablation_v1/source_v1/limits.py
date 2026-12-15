"""Finite six-subset experiment and independent tiny qualification budgets."""
PHASE_LIMITS = {
    "QUALIFY": dict(memory_bytes=256*1024**2, CPU_seconds=10,
                    science_seconds=12, alarm_seconds=15,
                    owner_wait_seconds=18, owner_reap_seconds=2),
    "SUBSETS": dict(memory_bytes=1024**3, CPU_seconds=180,
                    science_seconds=210, alarm_seconds=225,
                    owner_wait_seconds=235, owner_reap_seconds=5),
}
OUTPUT_FREE_BYTES=384*1024**2
OUTPUT_FILE_BYTES=48*1024**2
OUTPUT_PHASE_BYTES=256*1024**2
THREAD_KEYS=("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS",
             "NUMEXPR_NUM_THREADS","VECLIB_MAXIMUM_THREADS","BLIS_NUM_THREADS")
WORK_CAPS={
 "original_role_reads":226,"original_role_bytes":186402025,
 "endpoint_role_reads":38,"endpoint_role_bytes":687516,
 "worlds":32,"state_rows":15066,"law_graph_validations":64,"all_action_edges":32486,
 "actual_Actor_predict":105462,"A_predict":15066,"subset_predict":90396,
 "candidate_files":6,"candidate_value_passes":384,"candidate_value_updates":180792,
 "candidate_risk_passes":384,"candidate_risk_mixture_terms":48000000,
 "risk_atoms_per_state":1458,"risk_atoms_retained_per_policy":250000,
 "baseline_risk_metric_substitutions":30132,"baseline_root_risk_checks":64,
 "new_equal16_mixture_terms":653184,"old_endpoint_root_records_reused":128,
 "gradient":0,"training":0,"new_H":0,"new_world_or_seed":0,"solver":0,"native":0,
 "A_or_full_PG4_value_or_risk_DP":0,"qualification_checks":14
}
