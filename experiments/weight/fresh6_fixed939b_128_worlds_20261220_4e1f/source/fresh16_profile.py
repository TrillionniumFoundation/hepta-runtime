"""Observe named numerical images; never create an RNG or load a model."""
import argparse, importlib, os
from pathlib import Path
from fresh16_support import THREAD_KEYS, canonical, exclusive
def observe_profile(np, scipy, guard):
    from pinned_numeric_profile import observe, identity
    d = observe(np, scipy, guard)
    pcg = importlib.import_module(np.random.PCG64.__module__)
    gen = importlib.import_module(np.random.default_rng.__module__)
    generator = importlib.import_module(np.random.Generator.__module__)
    seed_sequence = importlib.import_module(np.random.SeedSequence.__module__)
    d["rng_contract"] = {"seed_bytes":16,"byteorder":"big","signed":False,
        "required_bit_generator_class":"numpy.random.PCG64",
        "PCG64_module":pcg.__name__,"PCG64_image":identity(pcg.__file__),
        "default_rng_module":gen.__name__,"default_rng_image":identity(gen.__file__),
        "Generator_module":generator.__name__,"Generator_image":identity(generator.__file__),
        "SeedSequence_module":seed_sequence.__name__,"SeedSequence_image":identity(seed_sequence.__file__),
        "unseeded_construction_permitted":False}
    d["scope"] = "Named numerical images, Python ELF, libm/libc, active fenv and affinity; not all OS/hardware dependencies."
    return d
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--output",required=True); a=ap.parse_args()
    for k in THREAD_KEYS: os.environ[k]="1"
    cpus=sorted(os.sched_getaffinity(0))[:2]; os.sched_setaffinity(0,cpus)
    import numpy as np
    import scipy
    from scipy.linalg import expm
    from pinned_numeric_profile import RoundingGuard
    d=observe_profile(np,scipy,RoundingGuard())
    exclusive(Path(a.output),canonical(d)+b"\n")
    print("Observed local preparation profile; 0 scientific entropy/model/Actor/DP calls.")
if __name__ == "__main__": main()
