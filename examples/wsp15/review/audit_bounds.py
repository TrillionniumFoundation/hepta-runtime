"""Development-only, read-only observer compiled in a private temporary directory."""
from pathlib import Path
from hashlib import sha256
import argparse, json, os, subprocess, sys, tempfile

PINS={
    "weight_program.rs":"0308b664b4360ae588ca462fc77e97a9ac52013d8f896a144956037aa7b7bc4c",
    "price_preview.rs":"bf966bcf05ee45fd377f83dfd440048d09414ece2c4135f6c5a5540bf502bc04",
    "libwsp15_swap_price.so":"a91860cd7eb0ab03d7bbb74151453628d56d4169f90a5c652d8db3bf498cc548",
    "packet":"6fd0ecf6ba098384ffcb76687634fc8fb15ede819e44e1874bc397077be7fd30"
}
def require(ok,msg):
    if not ok:raise ValueError(msg)

def checked(path):
    data=path.read_bytes()
    require(sha256(data).hexdigest()==PINS[path.name],path.name)
    return data

def observe(program):
    # Add the already-computed upper endpoint to diagnostics. The existing
    # ranking, eligibility, control, arithmetic and rollback code is unchanged.
    replacements={
      "let mut value = [0i64; 12];": "let mut value = [0i64; 12]; let mut upper = [0i64; 12];",
      "value[i] += episode(items)?[0];": "value[i] += episode(items)?[0]; upper[i] += episode(items)?[1];",
      "let w = vals(payload)?;": """ensure!(data==self.dev,"review excludes later holdout");
        let w = vals(payload)?;""",
      "for (i, item) in panel.iter_mut().enumerate() {": """println!("OBS {} {} {} {} {:?} {:?} {:?}", samples.len()/4, u8::from(v8), calls, puts, value, upper, missing);
            for (i, item) in panel.iter_mut().enumerate() {"""
    }
    for src,target in replacements.items():
        require(program.count(src)==1,src)
        program=program.replace(src,target)
    return program

def compile_probe(repo,source,kernels,temp):
    checked(repo/'src/mcp/weight_program.rs')
    checked(kernels/'libwsp15_swap_price.so')
    d=repo/'target/debug'
    libs=list((d/'deps').glob('libanyhow-*.rlib'))
    require(len(libs)==1,'expected one anyhow rlib')
    path=temp/'observer.rs'
    path.write_text(observe(checked(source).decode()))
    exe=temp/'observer'
    result=subprocess.run(['rustc','--edition','2021','-C','debuginfo=0','-C','link-arg=-Wl,--threads=1',
        '--extern',f'hepta_runtime={d}/libhepta_runtime.rlib','--extern',f'anyhow={libs[0]}',
        '-L',f'dependency={d}/deps','-L',f'native={kernels}',str(path),'-o',str(exe)],cwd=temp,capture_output=True)
    require(result.returncode==0,result.stderr.decode()[-2000:])
    return exe

def analyze(exe,kernels,packet):
    require(sha256(packet).hexdigest()==PINS["packet"],"packet")
    env=dict(os.environ,LD_LIBRARY_PATH=str(kernels))
    trial=subprocess.run([str(exe)],env=env,input=packet,capture_output=True,timeout=30)
    require(trial.returncode==0,trial.stderr.decode()[-1600:])
    output=trial.stdout.decode()
    require("receipt None swaps 8 original_ok true" in output,"original outcome")
    require("later" not in output,"unexpected later measurements")
    observations=[]
    for line in output.splitlines():
        if not line.startswith("OBS "):continue
        _,episodes,mode,calls,puts,arrays=line.split(" ",5)
        lower,upper,missing=json.loads("["+arrays.replace("] [","],[")+"]")
        require(len(lower)==len(upper)==len(missing)==12,"scenario count")
        require(int(episodes)==105 and int(mode)==len(observations)%2,"panel shape")
        require(all(a<=b for a,b in zip(lower,upper)),"interval order")
        observations.append(dict(readout=["raw","v8"][int(mode)],calls=int(calls),puts=int(puts),
            lower_sum_q32=lower,upper_sum_q32=upper,unknown=missing))
    require(len(observations)==10,"expected source plus four proposals")
    pairs=[]
    for j,k in enumerate([0,0.00258,0.0258,0.129,0.4128]):
        raw,v8=observations[2*j:2*j+2]
        # Maximize each missing payment in isolation. A nonpositive upper endpoint
        # for any scenario rules out strict positivity under every completion.
        opt=[min(x,y)//105 for x,y in zip(raw['upper_sum_q32'],v8['upper_sum_q32'])]
        lower=[min(x,y)//105 for x,y in zip(raw['lower_sum_q32'],v8['lower_sum_q32'])]
        pairs.append(dict(radius=k,raw=raw,v8=v8,
            nonpositive_upper_count=sum(x<=0 for x in opt),
            min_upper=min(opt)/2**32,max_upper=max(opt)/2**32,
            worst_upper_index=opt.index(min(opt)),worst_lower=min(lower)/2**32))
    return dict(source=PINS,episodes=105,holdout_measurements=0,swaps=8,
        ordering="4 * lag_index + fee_index, lags [1,250,1000], fees [0,.10,.25,.50]",
        optimistic_upper= "floor(min(raw upper sum, v8 upper sum)/105) in Q32",
        pairs=pairs)

def main():
    p=argparse.ArgumentParser()
    p.add_argument('repo',type=Path)
    p.add_argument('kernels',type=Path)
    a=p.parse_args()
    with tempfile.TemporaryDirectory(prefix="wsp15-bounds-") as td:
        root=a.repo.resolve()
        kernels=a.kernels.resolve()
        exe=compile_probe(root,root/'examples/wsp15/price_preview.rs',kernels,Path(td))
        print(json.dumps(analyze(exe,kernels,sys.stdin.buffer.read(20_000_000)),indent=2))

if __name__=="__main__":main()
