"""Render existing published aggregate counts; no model or scoring."""
import csv, hashlib, json, os, resource, sys, time
from pathlib import Path
start=time.monotonic(); cpu=time.process_time()
resource.setrlimit(resource.RLIMIT_CPU,(60,61))
resource.setrlimit(resource.RLIMIT_AS,(2147483648,2147483648))
ROOT=Path(__file__).resolve().parent
OUT=ROOT/"rendered";OUT.mkdir(exist_ok=False)
assert len(sys.argv)==2, "Usage: python render_from_report.py PATH_TO_PINNED_R12_REPORT"
p=Path(sys.argv[1])
raw=p.read_bytes()
assert hashlib.sha256(raw).hexdigest()=="07873865479d661e5a87348eb90f41e04752b99878506d2391bc481b00f98aed"
txt=raw.decode()
section=txt.split("### 4.2 14臂全表与公平比较口径",1)[1].split("OLS与feature GD",1)[0]
rows=[]
for line in section.splitlines():
    parts=[v.strip() for v in line.split("|")]
    if len(parts)==7 and parts[2].isdigit() and parts[3].isdigit():
        rows.append({"original_name":parts[1],"dev_correct":int(parts[2]),"test_correct":int(parts[3]),"test_rows":3498})
assert len(rows)==14
assert [x["test_correct"] for x in rows]==[2522,749,3071,2111,1166,335,985,1569,2013,2397,2514,2514,2620,2111]
labels=["Raw baseline","Raw body + teacher head","Full trained teacher","Closed-form OLS stitch","Diagonal stitch","Permuted-pair stitch control","Feature MSE GD: 10 steps","Feature MSE GD: 100 steps","Feature MSE GD: 1,000 steps","Label ridge","Label CE GD: 10 steps","Label CE GD: 100 steps","Label CE GD: 1,000 steps","HIA Q23 OLS"]
groups=["reference","direct","teacher","direct","direct","control","gradient","gradient","gradient","direct","gradient","gradient","gradient","direct"]
for row,label,group in zip(rows,labels,groups):
    row.update(label=label,group=group,accuracy_percent=100*row["test_correct"]/3498)
meta={"source_report_sha256":hashlib.sha256(raw).hexdigest(),"source_commit":"6b1b53aa45ec3bcc7827a2a0ca056b55845c07ad","source_url":"https://github.com/TrillionniumFoundation/hepta-runtime/tree/6b1b53aa45ec3bcc7827a2a0ca056b55845c07ad/experiments/weight/hcsn_fixed14_dev_then_test_20261221_4e1f_r3/completed","data":rows,"new_model_calls":0,"new_scoring_calls":0,"scope":"Display of existing fixed 14-arm aggregate counts. Exposed TEST. No new held-out claim."}
(OUT/"DATA.json").write_text(json.dumps(meta,ensure_ascii=False,indent=2)+"\n")
(OUT/"SOURCE_TABLE.txt").write_text("### 4.2 14臂全表与公平比较口径"+section)
with (OUT/"COUNTS.csv").open("w",newline="") as f:
    w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
os.environ["MPLCONFIGDIR"]=str(ROOT/"mpl_cache")
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch
plt.rcParams.update({"font.family":"DejaVu Sans","font.size":11,"axes.spines.top":False,"axes.spines.right":False,"axes.spines.left":False,"pdf.fonttype":42,"svg.fonttype":"none","savefig.facecolor":"white"})
colors={"reference":"#64748B","direct":"#1875B8","gradient":"#C87032","teacher":"#7556A6","control":"#A4AFBB"}
fig=plt.figure(figsize=(14.5,9.2),facecolor="white")
ax=fig.add_axes([.28,.235,.57,.61])
ys=list(range(14))
ax.barh(ys,[r["accuracy_percent"] for r in rows],height=.65,color=[colors[r["group"]] for r in rows],zorder=3)
ax.invert_yaxis();ax.set_yticks(ys,labels);ax.tick_params(axis="y",length=0,pad=12)
ax.set_xlim(0,100);ax.set_xticks([0,20,40,60,80,100]);ax.set_xlabel("TEST accuracy (%)",labelpad=8)
ax.grid(axis="x",color="#E4E9EF",linewidth=.8,zorder=0)
base=rows[0]["accuracy_percent"];ax.axvline(base,color="#455569",linestyle=(0,(4,4)),linewidth=1.2,zorder=2)
for y,r in zip(ys,rows):
    ax.text(1.018,y,f'{r["accuracy_percent"]:5.2f}%  |  {r["test_correct"]:,}',transform=ax.get_yaxis_transform(),va="center",ha="left",fontsize=10.8,color="#243244",clip_on=False)
fig.text(.06,.955,"Direct weight construction and gradient fitting",fontsize=23,weight="bold",color="#14243B")
fig.text(.06,.916,"HCSN fixed 14-arm experiment  ·  DEV n = 1,495  ·  exposed TEST n = 3,498",fontsize=12.5,color="#5A6879")
fig.text(.86,.86,"Accuracy  |  Correct",fontsize=10.5,color="#5A6879")
legend=[Patch(facecolor=colors[k],label=v) for k,v in [("reference","Raw reference"),("direct","Direct construction"),("gradient","Gradient fitting"),("teacher","Full trained teacher"),("control","Negative control")]]
fig.legend(handles=legend,loc="lower left",bbox_to_anchor=(.055,.135),ncol=5,frameon=False,fontsize=10.2,columnspacing=1.7)
fig.text(.06,.111,"Same target: OLS 2,111 vs feature GD1,000 2,013.  Task-label CE1,000 reaches 2,620; it optimizes a different objective.",fontsize=10.7,color="#243244")
fig.text(.06,.077,"The teacher includes upstream training. Fixed-step GD is not a proof of convergence. This figure adds no inference or scoring.",fontsize=10.5,color="#5A6879")
fig.text(.06,.042,"Source: hepta-runtime 6b1b53aa45ec  ·  Counts transcribed from verified R12 report (SHA-256 07873865…f98aed).",fontsize=9.5,color="#6B7788")
basefile=OUT/"Hepta_HCSN_Direct_vs_Gradient_20261221"
fig.savefig(str(basefile)+".png",dpi=180)
fig.savefig(str(basefile)+".svg")
fig.savefig(str(basefile)+".pdf")
plt.close(fig)
result={"status":"RENDERED_EXISTING_COUNTS","new_model_calls":0,"new_scoring_calls":0,"cpu_seconds":time.process_time()-cpu,"wall_seconds":time.monotonic()-start,"files":[]}
for p in sorted(OUT.iterdir()):
    b=p.read_bytes();result["files"].append({"name":p.name,"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()})
(OUT/"RENDER_RECEIPT.json").write_text(json.dumps(result,indent=2)+"\n")
print(json.dumps(result,sort_keys=True))
