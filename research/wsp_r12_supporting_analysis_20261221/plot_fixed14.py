"""Plot the complete fixed roster; no model or statistical experiment."""
from pathlib import Path
import json
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import Patch

ROOT=Path(__file__).resolve().parent
DEST=ROOT.parent/"library_uploads"
DEST.mkdir(exist_ok=True)
rows=json.loads((ROOT/"FIXED14_ROOT_REPORT_DATA.json").read_text())["rows"]
labels=["Raw baseline","Unaligned donor head","Anchored trained teacher",
    "Closed-form feature stitch (OLS)","Diagonal stitch","Permuted-teacher control",
    "Feature-MSE GD: 10 steps","Feature-MSE GD: 100 steps","Feature-MSE GD: 1,000 steps",
    "Label ridge","Label-CE GD: 10 steps","Label-CE GD: 100 steps",
    "Label-CE GD: 1,000 steps","HIA Q23: fixed OLS head"]
colors=["#34495e","#aab5c2","#6955a5","#c2524d","#aab5c2","#aab5c2",
    "#8ca5bb","#8ca5bb","#6686a2","#6f9a91","#6f9a91","#6f9a91","#167b70","#ca8733"]
plt.rcParams.update({"font.family":"DejaVu Sans","font.size":10.5,
    "axes.spines.top":False,"axes.spines.right":False,"axes.spines.left":False,
    "axes.edgecolor":"#bec7ce","text.color":"#203244","axes.labelcolor":"#203244",
    "xtick.color":"#536475","ytick.color":"#203244","svg.fonttype":"none"})
fig,(left,right)=plt.subplots(1,2,figsize=(16,9.5),sharey=True,
    gridspec_kw={"width_ratios":[1.02,1],"wspace":.15})
y=list(range(14))
for ax in (left,right):
    ax.set_axisbelow(True)
    ax.grid(axis="x",color="#e6ebef",linewidth=.8)
    ax.tick_params(axis="y",length=0)
    for lo,hi in [(2.5,8.5),(12.5,13.5)]:ax.axhspan(lo,hi,color="#f4f6f8",zorder=0)
test=[x["test_accuracy_pct"] for x in rows]
dev=[100*x["dev_correct"]/x["dev_n"] for x in rows]
left.barh(y,test,color=colors,height=.62,zorder=3)
left.scatter(dev,y,marker="D",facecolors="white",edgecolors="#203244",s=34,linewidths=1,zorder=5)
left.axvline(test[0],color="#34495e",linestyle=(0,(3,3)),linewidth=1,zorder=2)
left.set_yticks(y,labels)
left.invert_yaxis()
left.set_xlim(0,115)
left.set_xticks([0,20,40,60,80,100])
left.set_xlabel("Accuracy (%)")
left.set_title("A   Complete model evaluation",loc="left",fontsize=13,fontweight="bold",pad=16)
for i,v in enumerate(test):
    left.text(114,i,f"{v:.2f}%",va="center",ha="right",fontsize=9.8,
        color="#203244",fontweight="bold")
wins=[x["test_wins_vs_raw"] for x in rows]
losses=[-x["test_losses_vs_raw"] for x in rows]
right.barh(y,losses,color="#d8a29c",height=.62,zorder=3)
right.barh(y,wins,color="#2b9384",height=.62,zorder=3)
right.axvline(0,color="#34495e",linewidth=1,zorder=4)
right.set_xlim(-2700,800)
right.set_xticks([-2500,-2000,-1500,-1000,-500,0,500])
right.set_xlabel("Paired test rows relative to the raw baseline")
right.set_title("B   Corrections and regressions",loc="left",fontsize=13,fontweight="bold",pad=16)
for i,(w,l) in enumerate(zip(wins,losses)):
    if w:right.text(w+25,i,f"+{w}",va="center",fontsize=9.5,color="#17675d")
    if l:right.text(l-25,i,str(l),ha="right",va="center",fontsize=9.5,color="#965047")
fig.suptitle("HCSN: direct edits, gradient controls, and native construction",x=.265,y=.98,
    ha="left",fontsize=20,fontweight="bold")
fig.text(.265,.938,"Fixed 14-candidate roster · 3,498 official test rows · 8-cell QVI digit model",fontsize=12,color="#536475")
handles=[Patch(color="#6686a2",label="Official test"),
    Line2D([0],[0],marker="D",color="none",markerfacecolor="white",markeredgecolor="#203244",
        label="Previously used development (1,495 rows)"),
    Patch(color="#2b9384",label="Corrected"),Patch(color="#d8a29c",label="Regressed")]
fig.legend(handles=handles,loc="lower left",bbox_to_anchor=(.265,.065),ncol=2,frameon=False,fontsize=10.5)
fig.text(.265,.045,"Development is in sample for fitted heads. Teacher training and head fitting are separate costs.",fontsize=10,color="#536475")
fig.text(.265,.024,"The primary OLS edit was retained; HIA Q23 and OLS made identical predictions on all 4,993 saved rows.",fontsize=10,color="#536475")
fig.subplots_adjust(left=.265,right=.985,top=.89,bottom=.16)
for extension in ["png","svg"]:
    p=DEST/("Hepta_HCSN_Fixed14_Test_20261221."+extension)
    fig.savefig(p,dpi=180,facecolor="white")
    print(p)
plt.close(fig)
