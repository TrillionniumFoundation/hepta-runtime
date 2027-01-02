"""Transport exact existing Git objects; never execute qualification or source code."""
from __future__ import annotations
import base64, hashlib, json, os, signal, stat, subprocess, sys, time
from pathlib import Path

REPO = "TrillionniumFoundation/hepta-runtime"
ORIGIN = "https://github.com/TrillionniumFoundation/hepta-runtime.git"
MAIN = "0625f5ce50d15d9442e49bd4a8ef78227c1c9793"
BASE = 'ed5862f72d18a3e2405dc742fbac0fbed515365e'
SOURCE = '2f3397d27ad4f8fc3774ede5220dbb984a4d11e0'
TREE = 'af5b426326c279829987bff56c3ef85d9ee01c18'
CARRIER_REF = 'refs/heads/integration/hia-runtime-pagination-successor-object-transport-5ff1fe7-h75'
TARGET_REF = 'refs/heads/integration/hia-runtime-pagination-successor-source-5ff1fe7-h75'
PACK_PIN = (1173304, '4fafa710b30e488c27ba64f949d121521a9a83a46d063a5c00063e4aab733280')
MANIFEST_PIN = (29677, '9331122a2f7640a01807ea503d1e9f862c40875fe0c41e850bb7b8d0f0f8378c')
BOUNDARIES = ['ed5862f72d18a3e2405dc742fbac0fbed515365e']
EXPECTED_CARRIER_PATHS = {
    ".github/workflows/runtime-pagination-successor-object-transport.yml",
    ".github/workflows/cloud-compute.yml",
    ".github/transport/runtime-pagination-successor/transport.py",
    ".github/transport/runtime-pagination-successor/objects.pack",
    ".github/transport/runtime-pagination-successor/objects.json",
}

def require(value, reason):
    if not value:
        raise RuntimeError(reason)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def git_oid(kind, raw):
    return hashlib.sha1(kind.encode() + b" " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def read_regular(path):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and path.resolve(strict=True) == path,
            "ordinary canonical transport input required")
    raw = path.read_bytes()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(len(raw) == before.st_size and
            tuple(getattr(before, x) for x in fields) == tuple(getattr(path.lstat(), x) for x in fields),
            "transport input changed during read")
    return raw

def write_new(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)

def json_new(path, value):
    write_new(path, (json.dumps(value, indent=2, sort_keys=True) + "\n").encode())

def environment():
    env = {k:v for k,v in os.environ.items()
           if not k.startswith("GIT_") and k not in ("GH_TOKEN", "GITHUB_TOKEN")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null",
               GIT_TERMINAL_PROMPT="0", GIT_NO_REPLACE_OBJECTS="1", LC_ALL="C")
    if env.get("SSL_CERT_FILE"):
        env["GIT_SSL_CAINFO"] = env["SSL_CERT_FILE"]
    return env

def signal_group(pid, signum):
    try:
        os.killpg(pid, signum)
    except ProcessLookupError:
        pass

def require_new_branch(stdout):
    updates = [line.split(b"\t") for line in stdout.splitlines() if b"\t" in line]
    require(updates == [[b"*", (SOURCE+":"+TARGET_REF).encode(), b"[new branch]"]],
            "this attempt did not confirm exactly one new source ref")

def admission():
    require(os.environ.get("GITHUB_REPOSITORY") == REPO and
            os.environ.get("GITHUB_REF") == CARRIER_REF and
            os.environ.get("GITHUB_EVENT_NAME") == "push" and
            os.environ.get("GITHUB_RUN_ATTEMPT") == "1", "one exact carrier push required")
    event = json.loads(read_regular(Path(os.environ["GITHUB_EVENT_PATH"]).resolve(strict=True)))
    require(event["ref"] == CARRIER_REF and event.get("created") is True and
            event.get("deleted") is False and event.get("forced") is False and
            event["before"] == "0" * 40 and event["after"] == os.environ["GITHUB_SHA"] and
            event["repository"]["full_name"] == REPO, "carrier creation event differs")
    base = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True) / "hia-runtime-pagination-successor-object-transport-h75"
    inputs = Path(__file__).resolve(strict=True).parent
    raw = read_regular(inputs / "objects.json")
    require((len(raw), sha(raw)) == MANIFEST_PIN, "transport manifest pin differs")
    manifest = json.loads(raw)
    pack = read_regular(inputs / "objects.pack")
    require((len(pack), sha(pack)) == PACK_PIN and
            manifest["pack"]["bytes"] == PACK_PIN[0] and manifest["pack"]["sha256"] == PACK_PIN[1],
            "exact original object pack differs")
    require(manifest["head"] == SOURCE and manifest["tree"] == TREE and
            manifest["main"] == MAIN and manifest["base_source"] == BASE and manifest["delta_base"] == BASE
            and manifest["counts"] == {'commit': 2, 'tree': 20, 'blob': 28}
            and manifest["remote_parent_boundaries"] == BOUNDARIES
            and manifest["pack"]["non_thin"] is True,
            "exact source object domain differs")
    return base, manifest, pack

class Commands:
    def __init__(self, base, prefix):
        self.base, self.prefix, self.rows = base, prefix, []
    def run(self, argv, *, seconds=120, data=None, env=None):
        name = self.prefix + "-" + str(len(self.rows)).zfill(2)
        before = time.monotonic()
        child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, env=environment() if env is None else env,
                                 start_new_session=True)
        expired = False
        try:
            stdout, stderr = child.communicate(data, timeout=seconds)
        except subprocess.TimeoutExpired:
            expired = True
            signal_group(child.pid, signal.SIGTERM)
            try:
                stdout, stderr = child.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                signal_group(child.pid, signal.SIGKILL)
                stdout, stderr = child.communicate()
        write_new(self.base / "evidence" / (name+".stdout"), stdout)
        write_new(self.base / "evidence" / (name+".stderr"), stderr)
        self.rows.append({"argv":argv,"returncode":child.returncode,"timeout_seconds":seconds,
                          "timed_out":expired,"wall_seconds":time.monotonic()-before,
                          "stdout":{"bytes":len(stdout),"sha256":sha(stdout)},
                          "stderr":{"bytes":len(stderr),"sha256":sha(stderr)}})
        require(not expired and child.returncode == 0, "transport command failed: " + name)
        return stdout
    def git(self, repo, *args, **kwargs):
        return self.run(["git","-c","core.hooksPath=/dev/null","-c","credential.helper=",
                         "--git-dir="+str(repo),*args], **kwargs)

def heads(commands, repo, label, *, env=None):
    raw = commands.git(repo, "ls-remote", "--heads", ORIGIN, env=env)
    rows = {}
    for line in raw.decode().splitlines():
        oid, name = line.split("\t")
        require(len(oid)==40 and name not in rows and name.startswith("refs/heads/"),
                "invalid remote head inventory")
        rows[name] = oid
    json_new(commands.base/"evidence"/(label+".json"), rows)
    require(rows.get("refs/heads/main") == MAIN, "current main changed; do not overwrite it")
    return rows

def verify_boundaries(commands, repo, manifest):
    require(manifest["boundary_fetch"] == {"depth":1,"filter":None,
            "complete_current_trees":True,"complete_history":False},
            "exact ordinary shallow boundary scope required")
    require([row["commit"] for row in manifest["boundary_commits"]] == BOUNDARIES,
            "the actual complete source boundary object is required")
    config = commands.git(repo, "config", "--local", "--list")
    require(b"promisor" not in config and b"partialclone" not in config,
            "ordinary complete boundary objects required")
    require(not (repo/"info"/"grafts").exists(), "Git grafts are forbidden")
    require(set(read_regular(repo/"shallow").decode().splitlines()) == set(BOUNDARIES),
            "the explicit depth-one source boundary changed")
    for row in manifest["boundary_commits"]:
        raw = commands.git(repo, "cat-file", "commit", row["commit"])
        require(raw == base64.b64decode(row["raw_commit_base64"], validate=True)
                and git_oid("commit", raw) == row["commit"],
                "original remote parent commit bytes changed")
        leaves = commands.git(repo, "ls-tree", "-rz", "--full-tree", row["commit"])
        require(len(leaves.split(b"\0"))-1 == row["leaf_count"]
                and sha(leaves) == row["ls_tree_sha256"],
                "complete remote parent leaf frame changed")

def verify_objects(commands, repo, manifest):
    verify_boundaries(commands, repo, manifest)
    require(commands.git(repo,"for-each-ref","--format=%(refname)","refs/replace/") == b"",
            "replace refs are forbidden")
    require(not (repo/"objects"/"info"/"alternates").exists(), "object alternates are forbidden")
    observed = []
    for row in manifest["objects"]:
        raw = commands.git(repo,"cat-file",row["type"],row["oid"])
        require(len(raw)==row["bytes"] and sha(raw)==row["sha256"] and git_oid(row["type"],raw)==row["oid"],
                "original Git object changed")
        observed.append(row["oid"])
    require(len(observed)==50 and len(set(observed))==50, "exact 50-object domain required")
    for row in manifest["commits"]:
        raw = commands.git(repo,"cat-file","commit",row["oid"])
        require(raw == base64.b64decode(row["raw_commit_base64"],validate=True),
                "original author/committer/time/message/parent order changed")
    require(commands.git(repo,"rev-parse",SOURCE+"^{tree}").strip().decode()==TREE,
            "actual source tree changed")
    for parent in manifest["remote_parent_boundaries"]:
        commands.git(repo,"merge-base","--is-ancestor",parent,SOURCE)
    leaves = commands.git(repo,"ls-tree","-rz","--full-tree",SOURCE)
    require(len(leaves.split(b"\0"))-1 == manifest["leaf_count"] and sha(leaves)==manifest["ls_tree_sha256"],
            "complete original source leaf frame changed")
    actual = commands.git(repo,"diff","--name-status","-z",BASE,SOURCE).split(b"\0")
    if actual[-1] == b"": actual.pop()
    require(actual == [v.encode() for row in manifest["delta"] for v in (row["status"],row["path"])],
            "complete 29-path source delta changed")
    for row in manifest["delta"]:
        expected = row["after"]
        raw = commands.git(repo, "cat-file", "blob", expected["git_blob"])
        require(len(raw) == expected["bytes"] and sha(raw) == expected["sha256"]
                and git_oid("blob", raw) == expected["git_blob"],
                "complete changed source body differs")
    commands.git(repo, "fsck", "--full", "--strict", "--no-dangling", SOURCE)

def main():
    require(len(sys.argv)==2 and sys.argv[1] in ("prepare","publish"), "fixed transport phase required")
    phase=sys.argv[1]
    base, manifest, pack = admission()
    if phase=="prepare":
        base.mkdir(mode=0o700)
        (base/"evidence").mkdir(mode=0o700)
        (base/"private").mkdir(mode=0o700)
    require(base.is_dir() and base.resolve(strict=True)==base and
            stat.S_IMODE(base.stat().st_mode)==0o700, "private transport area differs")
    commands=Commands(base,phase);repo=base/"objects.git"
    result={"phase":phase,"source":SOURCE,"tree":TREE,"main_expected":MAIN,"target_ref":TARGET_REF,
            "carrier":os.environ["GITHUB_SHA"],"status":"RUNNING",
            "source_qualification_reexecuted":False,"hia_frontend_invoked":False,
            "native_compilation_invoked":False,"rust_invoked":False,
            "main_update_attempted":False,"push_attempted":False}
    try:
        if phase=="prepare":
            checkout=Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
            carrier=commands.run(["git","-c","core.hooksPath=/dev/null","-C",str(checkout),
                                  "cat-file","commit",os.environ["GITHUB_SHA"]])
            require([x[7:].decode() for x in carrier.partition(b"\n\n")[0].splitlines()
                     if x.startswith(b"parent ")]==[BASE], "carrier must have sole actual ed586 source parent")
            paths=commands.run(["git","-c","core.hooksPath=/dev/null","-C",str(checkout),
                                "diff","--name-only","-z",BASE,os.environ["GITHUB_SHA"]])
            require(set(x.decode() for x in paths.split(b"\0") if x)==EXPECTED_CARRIER_PATHS,
                    "carrier contains unreviewed source changes")
            commands.run(["git","init","--bare",str(repo)])
            commands.git(repo,"remote","add","origin",ORIGIN)
            before=heads(commands,repo,"heads-before-prepare")
            require(TARGET_REF not in before, "publication target already exists")
            commands.git(repo,"fetch","--depth=1","--no-tags","--no-recurse-submodules",
                         "origin",BASE,seconds=300)
            require(commands.git(repo,"rev-parse","FETCH_HEAD").strip().decode()==BASE,
                    "fetched source boundary changed")
            verify_boundaries(commands,repo,manifest)
            commands.git(repo,"index-pack","--stdin","--strict",data=pack)
            verify_objects(commands,repo,manifest)
            result["status"]="PREPARED"
        else:
            prepared=json.loads(read_regular(base/"evidence"/"prepare.json"))
            require(prepared["status"]=="PREPARED" and prepared["source"]==SOURCE and
                    prepared["carrier"]==os.environ["GITHUB_SHA"] and
                    prepared["push_attempted"] is False, "successful exact preparation required")
            verify_objects(commands,repo,manifest)
            before=heads(commands,repo,"heads-before-publish")
            require(TARGET_REF not in before, "publication target already exists")
            token=os.environ.get("GH_TOKEN")
            require(type(token) is str and len(token)>0, "standard workflow token required")
            askpass=base/"private"/"askpass.py"
            write_new(askpass,b"#!/usr/bin/env python3\nimport os,sys\nprint('x-access-token' if 'Username' in sys.argv[1] else os.environ['GH_TOKEN'])\n")
            askpass.chmod(0o700)
            env=environment();env.update(GIT_ASKPASS=str(askpass),GH_TOKEN=token)
            result["push_attempted"]=True
            # Empty expected value permits creation only, never replacement of any existing ref.
            push_stdout=commands.git(repo,"push","--porcelain","--atomic","--no-thin",
                         "--force-with-lease="+TARGET_REF+":",ORIGIN,SOURCE+":"+TARGET_REF,
                         seconds=180,env=env)
            require_new_branch(push_stdout)
            after=heads(commands,repo,"heads-after-publish")
            require(after.get(TARGET_REF)==SOURCE, "published exact source head not confirmed")
            result["other_head_drift"]={name:[before.get(name),after.get(name)]
               for name in set(before)|set(after) if name!=TARGET_REF and before.get(name)!=after.get(name)}
            result["status"]="PUBLISHED_EXACT_OBJECTS_ONLY"
    except BaseException as error:
        result["status"]="FAILED_OR_PUBLICATION_UNCONFIRMED"
        result["error"]={"type":type(error).__name__,"message":str(error)}
        raise
    finally:
        result["commands"]=commands.rows
        json_new(base/"evidence"/(phase+".json"),result)
        if (base/"private"/"askpass.py").exists():
            (base/"private"/"askpass.py").unlink()
        print(json.dumps({k:v for k,v in result.items() if k!="commands"},sort_keys=True),flush=True)

if __name__=="__main__":
    main()

