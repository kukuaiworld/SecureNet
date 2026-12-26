"""Offline UNSW-NB15 flow benchmark. Does not modify the active detector."""
import csv
import hashlib
import json
import time
from pathlib import Path
import numpy as np
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.inspection import permutation_importance
from sklearn.metrics import average_precision_score, precision_recall_fscore_support, classification_report

FIELDS = ['dur','spkts','dpkts','sbytes','dbytes','rate','sttl','dttl','sload','dload','sloss','dloss','sjit','djit','tcprtt']
EXCLUDED = 'Reconnaissance'

def read(split, seen):
    path = Path('UNSW_NB15_'+split+'-set.csv')
    features, labels = [], []
    with path.open(encoding='utf-8-sig') as f:
        for r in csv.DictReader(f):
            v = tuple(float(r[k]) for k in FIELDS)
            name = r['attack_cat'].strip()
            if v in seen or (split=='training' and name==EXCLUDED):
                continue
            seen.add(v)
            features.append(v)
            labels.append(name)
    return np.array(features), np.array(labels)

def main():
    seen=set()
    x,y=read('training',seen)
    t,z=read('testing',seen)
    assert EXCLUDED not in y and EXCLUDED in z and 'Normal' in y
    rng=np.random.default_rng(42)
    train,valid=np.split(rng.permutation(len(y)),[int(.8*len(y))])
    rf=RandomForestClassifier(n_estimators=60,max_depth=16,min_samples_leaf=3,
        class_weight='balanced_subsample',n_jobs=2,random_state=42).fit(x[train],y[train])
    iso=IsolationForest(random_state=42).fit(x[train][y[train]=='Normal'])
    def score(a):
        return np.maximum(1-rf.predict_proba(a)[:,list(rf.classes_).index('Normal')],-iso.score_samples(a))
    threshold=float(np.quantile(score(x[valid][y[valid]=='Normal']),.97))
    importance=permutation_importance(rf,x[valid[:2000]],y[valid[:2000]],n_repeats=2,random_state=42,scoring='f1_macro')
    start=time.perf_counter()
    scores=score(t)
    elapsed=time.perf_counter()-start
    alarm=scores>threshold
    truth=z!='Normal'
    p,r,f,_=precision_recall_fscore_support(truth,alarm,average='binary',zero_division=0)
    known=z!=EXCLUDED
    report=classification_report(z[known],rf.predict(t[known]),output_dict=True,zero_division=0)
    result=dict(training=len(train),validation=len(valid),test=len(z),excluded=EXCLUDED,
        unseen_count=int(sum(~known)),unseen_recall=alarm[~known].mean(),precision=p,recall=r,f1=f,
        average_precision=average_precision_score(truth,scores),false_positive_rate=alarm[~truth].mean(),
        flows_per_second=int(len(z)/elapsed),threshold=threshold,known=report,
        importance=dict(zip(FIELDS,importance.importances_mean)),
        checksums={a.name:hashlib.sha256(a.read_bytes()).hexdigest() for a in Path('.').glob('UNSW_NB15_*-set.csv')})
    Path('benchmark.json').write_text(json.dumps(result,indent=2))
    import joblib
    joblib.dump((rf,iso,threshold,FIELDS),'flow.joblib',compress=3)
    print({k:v for k,v in result.items() if not isinstance(v,dict)})

if __name__=='__main__':
    main()
