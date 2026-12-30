"""Offline export of finite-input logistic XGBoost trees without pickle."""
import json
from pathlib import Path
import numpy as np
from xgboost import XGBClassifier

def fit(x,y,weight=None,depth=5):
    return XGBClassifier(n_estimators=130,learning_rate=.10,max_depth=depth,n_jobs=4,
        reg_lambda=4,subsample=.9,colsample_bytree=.85,random_state=531,base_score=.5).fit(x,y,sample_weight=weight)

def export(model,cut,path):
    def convert(n):
        if 'leaf' in n:return n['leaf']
        children={v['nodeid']:convert(v) for v in n['children']}
        return [int(n['split'][1:]),float(np.float32(n['split_condition'])),children[n['yes']],children[n['no']]]
    trees=[convert(json.loads(t)) for t in model.get_booster().get_dump(dump_format='json')]
    Path(path).write_text(json.dumps(dict(cut=float(cut),trees=trees),separators=(',',':')))

def report(y,p):
    tp=int(np.count_nonzero(y&p));fp=int(p.sum())-tp;fn=int(y.sum())-tp
    return dict(n=len(y),tp=tp,fp=fp,fn=fn,precision=tp/max(1,tp+fp),recall=tp/max(1,tp+fn),
                f1=2*tp/max(1,2*tp+fp+fn),accuracy=1-(fp+fn)/len(y))
