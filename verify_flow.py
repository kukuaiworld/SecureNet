"""Verify held-out flow inference with an existing CSV row and no network replay."""
import csv
import os
os.environ.setdefault("DATABASE_URL","sqlite://")
from types import SimpleNamespace
from benchmark import FIELDS
from detector import detect

with open("UNSW_NB15_testing-set.csv",encoding="utf-8-sig") as stream:
    record=next(row for row in csv.DictReader(stream) if row["attack_cat"].strip()=="Generic")
context=dict(layer="network",flow_features={k:float(record[k]) for k in FIELDS})
event=SimpleNamespace(kind="flow", context=context, source="benchmark", ip="127.0.0.1",
    id="offline", authorized=True, sensitive=False, ts=1, target="", size=0)
features,score,evidence=detect([event],None)
print(evidence["deviations"]["flow"], "risk",score)
assert "flow_score" in features
