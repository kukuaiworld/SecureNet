"""Offline UNSW-NB15 flow benchmark. Does not modify the active detector."""
import csv
import hashlib
import json
import time
from pathlib import Path
import numpy as np
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer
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

def predict(bundle, rows):
    rf,iso,calibrator,fields,rf_cut,iso_cut = bundle
    prob = rf.predict_proba(rows)
    known = 1-prob[:,list(rf.classes_).index('Normal')]
    unusual = -iso.score_samples(rows)
    confidence = calibrator.predict(known)
    return prob, known, unusual, confidence, (known>rf_cut)|(unusual>iso_cut)

def main():
    seen=set()
    x,y=read('training',seen)
    t,z=read('testing',seen)
    assert EXCLUDED not in y and EXCLUDED in z and 'Normal' in y
    rng=np.random.default_rng(42)
    train,valid=np.split(rng.permutation(len(y)),[int(.8*len(y))])
    from sklearn.isotonic import IsotonicRegression
    from sklearn.metrics import f1_score, brier_score_loss
    def fit(indices,columns):
        return RandomForestClassifier(n_estimators=80,max_depth=18,min_samples_leaf=2,
            class_weight=None,n_jobs=2,random_state=42).fit(x[indices][:,columns],y[indices])
    # Rank on a training-only fold. Calibration and final test never select features.
    all_cols=list(range(len(FIELDS)))
    probe=fit(train[3000:],all_cols)
    importance=permutation_importance(probe,x[train[:3000]],y[train[:3000]],n_repeats=3,random_state=42,scoring='f1_macro')
    cols=[int(i) for i in np.argsort(-importance.importances_mean)[:12]]
    selected=[FIELDS[i] for i in cols]
    rf=fit(train,cols)
    normal=train[y[train]=='Normal']
    iso=make_pipeline(FunctionTransformer(np.log1p),IsolationForest(random_state=42,n_estimators=120)).fit(x[normal][:,cols])
    calibration, operating=np.array_split(valid,2)
    def known_score(idx):
        return 1-rf.predict_proba(x[idx][:,cols])[:,list(rf.classes_).index('Normal')]
    calibrator=IsotonicRegression(out_of_bounds='clip').fit(known_score(calibration), y[calibration]!='Normal')
    clean=operating[y[operating]=='Normal']
    # Choose on validation only. Reserve room for independent anomaly alerts.
    raw_valid=known_score(operating)
    iso_valid=-iso.score_samples(x[operating][:,cols])
    positives=y[operating]!='Normal'
    candidates=[]
    for q in (.98,.99,.995,.999):
        ic=float(np.quantile(iso_valid[~positives],q))
        for rc in np.linspace(.05,.99,95):
            hit=(raw_valid>rc)|(iso_valid>ic)
            if hit[~positives].mean()<=.05:
                tp=int(sum(hit & positives))
                candidates.append((2*tp/(hit.sum()+positives.sum()),float(rc),ic))
    _,threshold,iso_cut=max(candidates)
    bundle=(rf,iso,calibrator,selected,threshold,iso_cut)
    start=time.perf_counter()
    prob,raw,novel,confidence,alarm=predict(bundle,t[:,cols])
    elapsed=time.perf_counter()-start
    scores=np.maximum(raw/threshold,novel/iso_cut)
    truth=z!='Normal'
    p,r,f,_=precision_recall_fscore_support(truth,alarm,average='binary',zero_division=0)
    known=z!=EXCLUDED
    report=classification_report(z[known],rf.classes_[prob[known].argmax(axis=1)],output_dict=True,zero_division=0)
    rare={}
    for label in rf.classes_:
        count=int(sum(y[train]==label))
        if label!='Normal' and count<.01*len(train):
            mask=z==label
            rare[str(label)]=dict(train=count,test=int(mask.sum()),alerts=int(alarm[mask].sum()),
                correct_alerts=int(sum(mask & alarm & (rf.classes_[prob.argmax(axis=1)]==label) & (prob.max(axis=1)>=.60))))
    result=dict(selected=selected,rare=rare,iso_threshold=iso_cut,
        independent_anomalies=int(sum((novel>iso_cut)&(raw<=threshold))),
        brier=float(brier_score_loss(truth,confidence)),
        known_detection_recall=float(alarm[truth&known].mean()),
        selection_before=float(f1_score(y[train[:3000]],probe.predict(x[train[:3000]]),average='macro')),
        selection_after=float(f1_score(y[train[:3000]],fit(train[3000:],cols).predict(x[train[:3000]][:,cols]),average='macro')),
        training=len(train),validation=len(valid),test=len(z),excluded=EXCLUDED,
        unseen_count=int(sum(~known)),unseen_recall=alarm[~known].mean(),precision=p,recall=r,f1=f,
        average_precision=average_precision_score(truth,scores),false_positive_rate=alarm[~truth].mean(),
        flows_per_second=int(len(z)/elapsed),threshold=threshold,known=report,
        importance=dict(zip(FIELDS,importance.importances_mean)),
        checksums={a.name:hashlib.sha256(a.read_bytes()).hexdigest() for a in Path('.').glob('UNSW_NB15_*-set.csv')})
    Path(__file__).with_name('benchmark.json').write_text(json.dumps(result,indent=2))
    import joblib
    joblib.dump(bundle,'flow.joblib',compress=3)
    print({k:v for k,v in result.items() if not isinstance(v,dict)})

if __name__=='__main__':
    main()
