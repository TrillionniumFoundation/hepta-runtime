"""Build without modifying any Runtime source. The optional fixture uses the actual R15 module."""
import os,re,json,argparse,subprocess,tempfile,hashlib,shutil
from pathlib import Path
HERE=Path(__file__).resolve().parent
MODULE="0308b664b4360ae588ca462fc77e97a9ac52013d8f896a144956037aa7b7bc4c"

def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def require(v,why):
    if not v:raise RuntimeError(why)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("libdir",type=Path)
    parser.add_argument("--module",type=Path,help="Trusted R15 src/mcp/weight_program.rs")
    parser.add_argument("--private",type=Path,help="T/N archive from fixture16.py")
    parser.add_argument("--fetch",action="store_true",help="Allow Cargo to fetch pinned crates")
    args=parser.parse_args()
    root=args.libdir.resolve()
    manifest=json.loads((HERE.parent/"evidence"/"build.json").read_text())
    for key in ("cuts","action","patch","settle","risk","choose16","witness"):
        require(sha(root/f"libwsp16_{key}.so")==manifest[key]["artifact_sha256"],"unverified HIA binary")
    env=dict(os.environ)
    env["LD_LIBRARY_PATH"]=str(root)+os.pathsep+env.get("LD_LIBRARY_PATH","")
    env["RUSTFLAGS"]=f"--cfg runtime_host -Lnative={root} -C link-arg=-Wl,--threads=1"
    testargs=["--test-threads=1"]
    if args.private:
        env["WSP16_FIXTURE"]=str(args.private.resolve())
        testargs.append("--include-ignored")
    def run(*cmd):
        return subprocess.run(cmd,check=True,text=True,env=env,stdout=subprocess.PIPE).stdout.strip()
    def summary(output,expected):
        tests=sorted(re.findall(r"^test tests::(\w+) \.\.\. ok$",output,re.M))
        require(len(tests)==expected and "0 failed" in output,"incomplete tests")
        return {"passed":len(tests),"cases":tests}
    with tempfile.TemporaryDirectory() as d:
        temp=Path(d)
        code=HERE/"native16.rs"
        exe=temp/"standalone"
        receipt=dict(source=sha(code),rustc=run("rustc","-V"),private=bool(args.private),
                     build_manifest=sha(HERE.parent/"evidence"/"build.json"))
        run("rustc","--edition","2024","--test","-L",f"native={root}",code,"-o",exe)
        receipt["standalone"]=summary(run(exe,*testargs),9+bool(args.private))
        if args.module:
            require(sha(args.module)==MODULE,"wrong Runtime revision")
            receipt["module"]=MODULE
            receipt["cargo"]=run("cargo","-V")
            shutil.copy(code,temp/"native16.rs")
            shutil.copy(args.module,temp/"weight_program.rs")
            shutil.copy(HERE/"Cargo.fixture.toml",temp/"Cargo.toml")
            shutil.copy(HERE/"Cargo.fixture.lock",temp/"Cargo.lock")
            (temp/"binding.rs").write_text('pub mod mcp { #[path="'+str(temp/"weight_program.rs")+'"] pub mod weight_program; }\n')
            out=run("cargo","test","--manifest-path",temp/"Cargo.toml","--test","native16",
                    "--locked" if args.fetch else "--frozen","--",*testargs)
            receipt["runtime"]=summary(out,10+bool(args.private))
        print(json.dumps(receipt,indent=2,sort_keys=True))

if __name__=="__main__":main()
