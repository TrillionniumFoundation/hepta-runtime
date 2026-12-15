"""Frozen bounds for only new axis-proposal actual validation and tiny link qualification."""
PHASE_LIMITS = {
    "QUALIFY": dict(memory_bytes=256*1024**2, CPU_seconds=10,
                    science_seconds=12, alarm_seconds=15,
                    owner_wait_seconds=18, owner_reap_seconds=2),
    "VALIDATE": dict(memory_bytes=2*1024**3, CPU_seconds=300,
                    science_seconds=330, alarm_seconds=345,
                    owner_wait_seconds=355, owner_reap_seconds=5),
}
OUTPUT_FREE_BYTES = 384*1024**2
OUTPUT_FILE_BYTES = 48*1024**2
OUTPUT_PHASE_BYTES = 256*1024**2
