"""Actual randomized paired CPU timing on equivalent bounded hash inputs."""
if not __debug__:raise SystemExit("active assertions required")
from contextlib import ExitStack
import ctypes,_ctypes,hashlib,json,os,random,statistics,subprocess,sys
from pathlib import Path

CORE=Path(sys.argv[1]);RUNTIME=Path(sys.argv[2]);RUSTC=Path(sys.argv[3]).resolve(strict=True)
D=Path(sys.argv[4]).resolve(strict=True);O=Path(sys.argv[5]);O.mkdir(exist_ok=False)
sys.path.insert(0,str(CORE.resolve()))
from hepta.hia_program_selfhost import _sealed_executable
from hepta.native_mapping_identity import verify_loaded_symbols
sha=lambda b:hashlib.sha256(b).hexdigest()
original=subprocess.check_output(["git","-C",str(RUNTIME),"show","85b924cbff58002735a45a6c1c91338e5e89731f:src/utils/line_hash.rs"])
a=original.index(b"fn fnv1a_8(");b=original.index(b"\n}\n",a)+2
fn=original[a:b]
rs=O/"reference.rs";rs.write_bytes(fn+b'''
#[no_mangle] pub unsafe extern "C" fn bench_hash(p:*const u8,n:u64)->u64 {
    let bytes=std::slice::from_raw_parts(p,n as usize);
    // Benchmark inputs generated here are ASCII and independently validated.
    // The original Rust function's &str is already UTF-8; don't charge validation.
    fnv1a_8(std::str::from_utf8_unchecked(bytes)) as u64
}
''')
rust_so=O/"rust.so";subprocess.run([str(RUSTC),"--crate-type","cdylib","--edition=2021","-C","opt-level=3","-C","panic=abort",str(rs),"-o",str(rust_so)],check=True)
cpp=O/"cpp.cc";cpp.write_text('''#include <cstdint>
extern "C" uint64_t bench_hash(const uint8_t* p,uint64_t n) {
 uint32_t h=2166136261U;for(uint64_t i=0;i<n;i++) h=(h^p[i])*16777619U;
 uint16_t f=static_cast<uint16_t>((h>>16)^(h&65535U));return static_cast<uint8_t>((f>>8)^(f&255U));
}
''')
cpp_so=O/"cpp.so";subprocess.run(["g++","-O3","-shared","-fPIC",str(cpp),"-o",str(cpp_so)],check=True)
obs=O/"measure.so";subprocess.run(["gcc","-O3","-shared","-fPIC",str(D/"measure_hash_plan.c"),"-o",str(obs)],check=True)
observer=ctypes.CDLL(str(obs));P=ctypes.c_void_p;U=ctypes.c_uint64
observer.measure.argtypes=[P,P,U,U,ctypes.POINTER(U)];observer.measure.restype=U
paths={"hia_calls":D/"final-full-actual/complete.so","hia_inline":D/"inlined-actual/complete.so","hia_v5":D/"v5-actual/complete.so","hia_word":D/"unrolled-actual/complete.so","hia_word_v5":D/"unrolled-v5-actual/complete.so","hia_wide":D/"wide-state-actual/complete.so","hia_wide_v5":D/"wide-state-v5-actual/complete.so","rust":rust_so,"cpp":cpp_so}
hashes={};fs={};rng=random.Random(20261230);results={}
with ExitStack() as stack:
    for n,path in paths.items():
        raw=path.read_bytes();fd,_=_sealed_executable(raw);stack.callback(os.close,fd);assert os.pread(fd,len(raw)+1,0)==raw
        lib=ctypes.CDLL("/proc/self/fd/"+str(fd),mode=os.RTLD_LOCAL|os.RTLD_NOW);stack.callback(_ctypes.dlclose,lib._handle)
        symbol="line_hash_bytes" if n.startswith("hia") else "bench_hash"
        f=getattr(lib,symbol);verify_loaded_symbols(fd,{symbol:f});fs[n]=ctypes.cast(f,P)
        f.argtypes=[P,U];f.restype=U;hashes[n]=sha(raw)
    for length in (8,32,256,4096,65536,1048576):
        loops=max(8,min(131072,(1<<20)//length));rows=[]
        for r in range(9):
            data=bytes(rng.randrange(32,127) for _ in range(length));assert data.decode("ascii").encode()==data
            buf=ctypes.create_string_buffer(data);addr=ctypes.cast(buf,P)
            h=2166136261
            for byte in data:h=((h^byte)*16777619)&0xffffffff
            h16=(h^(h>>16))&0xffff;want=((h16>>8)^h16)&255
            order=list(fs);rng.shuffle(order);times={}
            for name in order:
                value=U();duration=observer.measure(fs[name],addr,length,loops,ctypes.byref(value))
                assert duration>0 and value.value==want*loops,(name,length,value.value,want)
                times[name]=duration
            rows.append({"order":order,"cpu_ns":times,"input_sha256":sha(data),"expected_hash":want})
        results[str(length)]={"iterations_per_round":loops,"rounds":rows,
            "median_ns_per_call":{n:statistics.median(r["cpu_ns"][n] for r in rows)/loops for n in fs}}
        print(json.dumps({str(length):results[str(length)]["median_ns_per_call"]},sort_keys=True),flush=True)
report={"schema":"hepta.audit.actual-line-hash-plan-horizon.v1","artifacts_sha256":hashes,
        "original_rust_reference_sha256":sha(fn),"actual_observer_sha256":sha(obs.read_bytes()),
        "actual_paired_rounds_per_length":9,"results":results,
        "native_extent_profile":"read-only 1MiB numeric caller guard; original Rust reference &str already valid UTF8",
        "timing_scope":"thread CPU, randomized same-input paired order, no host per-byte benchmark loop",
        "production_activated":False,"whole_program_performance_proved":False}
(O/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
