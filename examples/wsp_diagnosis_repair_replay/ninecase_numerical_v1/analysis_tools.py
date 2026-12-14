"""Metrics and fixed paired uncertainty; they never choose test-based edits."""
import numpy as np
from io_support import need

def metrics(logits,labels,torch):
    logits=logits.detach().cpu()
    need(bool(logits.isfinite().all()),"finite model logits")
    pred=logits.argmax(1)
    confusion=torch.bincount(labels*10+pred,minlength=100).reshape(10,10)
    counts=confusion.sum(1)
    need(bool((counts>0).all()),"all ten classes observed")
    recall=(confusion.diag().double()/counts).numpy()
    p=logits.double().softmax(1)
    target=torch.nn.functional.one_hot(labels,10).double()
    return {"accuracy":float(confusion.trace().double()/confusion.sum()),
        "balanced_accuracy":sum(recall.tolist())/10,"recall":recall.tolist(),"confusion":confusion.tolist(),
        "CE":float(torch.nn.functional.cross_entropy(logits.double(),labels)),
        "Brier_sum_classes":float((p-target).square().sum(1).mean())}

def admissible(source,current):
    gain=current["balanced_accuracy"]-source["balanced_accuracy"]
    loss=max(a-b for a,b in zip(source["recall"],current["recall"]))
    return gain>0 and loss<=0.02

def choose(evaluated,source):
    eligible=[x for x in evaluated if x["changed"] and x["construction_valid"] and admissible(source,x["validation"])]
    return max(eligible,key=lambda x:(x["validation"]["balanced_accuracy"],-x["L2"],-x["order"])) if eligible else None

def uncertainty(cases,correct,labels_by_dataset,methods,comparisons,reps=4000,seed=20261214):
    """Joint per-image outcome patterns retain dependence across seeds/arms."""
    rng=np.random.default_rng(seed)
    samples=np.zeros((reps,len(methods)),dtype=np.float64)
    means=np.zeros(len(methods),dtype=np.float64)
    groups=[]
    for dataset in ("MNIST","Fashion-MNIST"):
        cohort=[c for c in cases if c["dataset"]==dataset]
        y=labels_by_dataset[dataset]
        delta=np.stack([sum((correct[c["id"]][m].astype(np.int16)-
                             correct[c["id"]]["source"].astype(np.int16)) for c in cohort)
                        for m in methods],axis=1)
        for label in range(10):
            values=delta[y==label]
            patterns,counts=np.unique(values,axis=0,return_counts=True)
            n=len(values); probability=counts.astype(np.float64)/n
            draws=rng.multinomial(n,probability,size=reps)
            samples+=(draws@patterns)/(n*10*len(cases))
            means+=values.mean(0)/(10*len(cases))
            groups.append({"dataset":dataset,"class":label,"images":n,"joint_patterns":len(patterns)})
    arms={}
    for i,m in enumerate(methods):
        arms[m]={"mean_balanced_accuracy_gain_pp":float(100*means[i]),
            "pointwise_95_percent_interval_pp":(100*np.quantile(samples[:,i],[.025,.975])).tolist()}
    contrasts=[]
    for a,b in comparisons:
        i,j=methods.index(a),methods.index(b)
        contrasts.append({"first":a,"second":b,"mean_difference_pp":float(100*(means[i]-means[j])),
            "pointwise_95_percent_interval_pp":(100*np.quantile(samples[:,i]-samples[:,j],[.025,.975])).tolist()})
    return {"replicates":reps,"seed":seed,"groups":groups,"arms":arms,"contrasts":contrasts,
        "conditional_on_fixed_historical_source_models":True,"simultaneous_familywise_interval":False,
        "used_for_selection":False}
