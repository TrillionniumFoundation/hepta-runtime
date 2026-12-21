"""Exact original Phase A PRICE metric function, AST identity bound."""
def price_metrics(rows,labels):
    import numpy as np
    z=np.array([np.frombuffer(bytes.fromhex(x['price_unmerged_hex']),dtype='<f4').astype(np.float64) for x in rows])
    y=np.asarray(labels,dtype=np.int64);pred=z.argmax(axis=1)
    shift=z-z.max(axis=1,keepdims=True);prob=np.exp(shift);normal=prob.sum(axis=1,keepdims=True);prob/=normal
    ce=np.log(normal[:,0])-shift[np.arange(len(y)),y]
    brier=np.sum((prob-np.eye(7)[y])**2,axis=1)
    confusion=np.zeros((7,7),dtype=np.int64)
    for a,b in zip(y,pred):confusion[a,b]+=1
    return {'rows':len(y),'correct':int(np.sum(pred==y)),'accuracy':float(np.mean(pred==y)),
            'raw_logit_CE':float(np.mean(ce)),'Brier':float(np.mean(brier)),
            'confusion':confusion.tolist(),'per_row_correct':(pred==y).tolist(),
            'per_row_CE':ce.tolist(),'per_row_Brier':brier.tolist(),
            'metric_arithmetic':'F64 stable statistics on original unmerged F32 logits; no temperature change'}
