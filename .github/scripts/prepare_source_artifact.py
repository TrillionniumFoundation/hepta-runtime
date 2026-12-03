"""Obtain a private URL for one immutable original failed artifact; never execute it."""
import hashlib,json,os,pathlib,sys,urllib.error,urllib.parse,urllib.request
REPO="TrillionniumFoundation/hepta-runtime"
ID=15704386973
SIZE=136838203
SHA="fdf6f2dfb20387b8e55c0a4e97f1a8e970530a353480d1243da3ca88adcf3cb8"
HEAD="0f72a0a8c777c1c0545f83ee7d23b51299517ed7"
RUN=47071892358
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,request,fp,code,message,headers,new_url):return None
def pairs(rows):
    value={}
    for key,item in rows:
        if key in value:raise ValueError("duplicate JSON key")
        value[key]=item
    return value
def api(path,redirect=False):
    token=os.environ["GITHUB_TOKEN"]
    if not token or "\n" in token or "\r" in token:raise ValueError("invalid API credential")
    url="https://api.github.com/repos/"+REPO+"/"+path
    request=urllib.request.Request(url,headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28","User-Agent":"hepta-original-failed-artifact-reader"})
    try:
        with urllib.request.build_opener(NoRedirect).open(request,timeout=30) as response:
            if redirect or response.status!=200:raise ValueError("unexpected API result")
            raw=response.read(1048577)
            if len(raw)>1048576:raise ValueError("metadata exceeds cap")
            return json.loads(raw,object_pairs_hook=pairs)
    except urllib.error.HTTPError as error:
        if redirect and error.code in (301,302,303,307,308):
            url=error.headers["Location"];parsed=urllib.parse.urlsplit(url);host=parsed.hostname or ""
            if not(parsed.scheme=="https" and parsed.username is None and parsed.password is None and parsed.port in (None,443) and not parsed.fragment):raise ValueError("invalid artifact URL")
            if not(host.endswith((".blob.core.windows.net",".githubusercontent.com",".s3.amazonaws.com")) or host=="objects.githubusercontent.com"):raise ValueError("artifact host outside official storage")
            return url
        raise RuntimeError("GitHub API refused status "+str(error.code)) from None
meta=api("actions/artifacts/"+str(ID))
if (meta["id"],meta["size_in_bytes"],meta["digest"],meta["expired"])!=(ID,SIZE,"sha256:"+SHA,False):raise ValueError("original artifact metadata differs")
if (meta["workflow_run"]["id"],meta["workflow_run"]["head_sha"])!=(RUN,HEAD):raise ValueError("original run or exact source differs")
run=api("actions/runs/"+str(RUN))
if run["id"]!=RUN or run["head_sha"]!=HEAD or run["repository"]["full_name"]!=REPO:raise ValueError("run/source/repository differs")
url=api("actions/artifacts/"+str(ID)+"/zip",redirect=True)
request={"download_url":url,"expected_bytes":SIZE,"expected_sha256":SHA}
path=pathlib.Path(sys.argv[1])
with path.open("x",encoding="utf8") as stream:json.dump(request,stream);stream.write("\n")
os.chmod(path,0o600)
public={"artifact":meta,"run":{"id":RUN,"head_sha":HEAD,"status":run["status"],"conclusion":run["conclusion"]},"product_execution":False,"original_failure_reclassified_as_pass":False}
with path.with_name("prepared-source-artifact-metadata.json").open("x",encoding="utf8") as stream:json.dump(public,stream,sort_keys=True);stream.write("\n")
print(json.dumps({"artifact":ID,"bytes":SIZE,"sha256":SHA,"original_run":RUN,"original_head":HEAD,"URL_printed":False}))
