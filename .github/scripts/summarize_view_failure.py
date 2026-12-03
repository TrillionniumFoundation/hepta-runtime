import base64,json,pathlib,re,os
root=pathlib.Path(os.environ["RUNNER_TEMP"])/"root-fs-v4-original-view-readback-v1"
report=json.loads((root/"report.json").read_text())
print("ORIGINAL_ARTIFACT_READBACK_REPORT "+json.dumps(report,sort_keys=True))
path=root/"selected-sources.json"
if path.exists():
    sources=json.loads(path.read_text());sites=[]
    pattern=re.compile(r"chmod|utime|touch\(|os\.link|\.hardlink|copytree|copy_evidence|make_writ|restore_mode|source_files|def _stamp|shutil\.copy|^from |^import ")
    for row in sources:
        raw=base64.b64decode(row["data_base64"],validate=True);text=raw.decode("utf8");lines=text.splitlines()
        matches=[{"line":i+1,"text":"\n".join(lines[max(0,i-2):i+3])} for i,line in enumerate(lines) if pattern.search(line)]
        sites.append({"path":row["path"],"bytes":row["bytes"],"sha256":row["sha256"],"matches":matches})
    encoded=json.dumps(sites,sort_keys=True)+"\n"
    (root/"source-mutation-sites.json").write_text(encoded)
    print("SOURCE_MUTATION_SITES "+encoded)
