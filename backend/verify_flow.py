"""Replay benchmark features offline and verify the runtime alert paths."""
import os
from types import SimpleNamespace
import json
from pathlib import Path

import numpy as np

os.environ.setdefault("DATABASE_URL", "sqlite://")
from benchmark import FIELDS, EXCLUDED, read, predict
from detector import detect, flow_bundle

def main():
    report=json.loads(Path(__file__).with_name('benchmark.json').read_text())
    bundle=flow_bundle()
    _,_,_,selected,rf_cut,iso_cut=bundle
    assert selected==report["selected"]
    seen=set()
    _,train_labels=read("training",seen)
    assert EXCLUDED not in train_labels
    x,y=read("testing",seen)
    matrix=x[:,[FIELDS.index(k) for k in selected]]
    prob,raw,novel,confidence,alarm=predict(bundle,matrix)
    independent=(novel>iso_cut)&(raw<=rf_cut)
    assert independent.sum()==report["independent_anomalies"]>0
    assert np.isclose(alarm[y==EXCLUDED].mean(),report["unseen_recall"])
    for label,row in report["rare"].items():
        assert alarm[y==label].sum()==row["alerts"]
    for mode,mask in {"independent":independent,"known":(raw>rf_cut)&(prob.max(axis=1)>.6),
                       "unseen":(y==EXCLUDED)&alarm,"normal":(y=="Normal")&~alarm}.items():
        index=np.flatnonzero(mask)[0]
        context=dict(layer="network",flow_features=dict(zip(selected,matrix[index])))
        event=SimpleNamespace(kind="flow", context=context, source="benchmark", ip="127.0.0.1",
            id="offline", authorized=True, sensitive=False, ts=1, target="", size=0)
        features,score,evidence=detect([event],None)
        assert (score>=65)==alarm[index]
        assert evidence["deviations"]["flow"]["calibrated_attack_probability"]==round(float(confidence[index]),3)
        print(mode,score,list(evidence["signals"]))
    print("Verified",len(x),"flow decisions and",len(report['rare']), "rare class totals")

if __name__=="__main__":
    main()
