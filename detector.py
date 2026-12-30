import hashlib
import io
import os
import random
from functools import lru_cache
from pathlib import Path

import joblib
from sklearn.ensemble import IsolationForest
import hmac
from db import models, uid, hosted, artifacts

def secret(name):
    value = os.environ[name]
    if (not 32 <= len(value) <= 128 or not value.isascii() or not value.isprintable()
            or " " in value or len(set(value)) < 14
            or any(x in value.lower() for x in ("synthetic","demo","example","changeme","change-me","password","replace","default"))):
        raise RuntimeError("Invalid hosted secret configuration")
    return value

signing_key = secret("MODEL_SIGNING_KEY").encode() if hosted else None

ROOT = Path(os.getenv("MODEL_DIR", "models"))
KEYS = ("events", "failures", "addresses", "megabytes", "privileges")

def vector(features):
    return [features[k] for k in KEYS]

def anomaly(model, features):
    raw = -model.score_samples([vector(features)])[0]
    return max(0, min(100, round((raw - .42) * 300)))

def checksum(version, data):
    if hosted:
        return hmac.digest(signing_key, version.encode() + b"\0" + data, "sha256").hex()
    return hashlib.sha256(data).hexdigest()

def load(version, digest, c=None):
    if hosted:
        data = c.scalar(artifacts.select().with_only_columns(artifacts.c.payload)
                        .where(artifacts.c.id == version))
        if data is None:
            raise RuntimeError("Missing hosted model")
    else:
        data = (ROOT / (version + ".joblib")).read_bytes()
    return deserialize(version, digest, data)

@lru_cache(maxsize=4)
def deserialize(version, digest, data):
    if not hmac.compare_digest(checksum(version, data), digest):
        raise RuntimeError("Artifact integrity check failed")
    return joblib.load(io.BytesIO(data))

def train(c, rows, initial=False):
    rng = random.Random(17)
    baseline = [[rng.randint(1, 12), rng.choice([0, 0, 0, 1, 2]), rng.choice([1, 1, 2]),
                 rng.randint(0, 20), rng.choice([0, 0, 0, 1])] for _ in range(300)]
    split = int(len(rows) * .75)
    benign = [vector(r.features) for r in rows[:split] if r.verdict == "benign"]
    if not initial and not benign:
        raise ValueError("Need a confirmed benign case in the earliest 75% of labels")
    model = IsolationForest(n_estimators=96, random_state=42).fit(baseline + benign)
    counts = dict(tp=0, tn=0, fp=0, fn=0)
    for r in rows[split:]:
        predicted = anomaly(model, r.features) >= 70
        actual = r.verdict == "malicious"
        counts[("t" if predicted == actual else "f") + ("p" if predicted else "n")] += 1
    metrics = dict(counts, confirmed_training=len(benign), synthetic_training=len(baseline),
                   holdout=len(rows)-split)
    version = uid()
    buffer = io.BytesIO()
    joblib.dump(model, buffer, compress=3)
    data = buffer.getvalue()
    digest = checksum(version, data)
    if not hosted:
        ROOT.mkdir(exist_ok=True, parents=True)
        (ROOT / (version + ".joblib")).write_bytes(data)
    c.execute(models.insert().values(id=version, state="active" if initial else "candidate",
                                     digest=digest, metrics=metrics))
    if hosted:
        c.execute(artifacts.insert().values(id=version, payload=data))
    return version

@lru_cache(maxsize=1)
def flow_bundle():
    if hosted:
        raise RuntimeError("Hosted flow model unavailable")
    return joblib.load("flow.joblib")

DEVICE_FIELDS=("connections","ports","destinations","sent","received","new_connections","owners","short_lived")

@lru_cache(maxsize=16)
def device_fit(samples):
    # First portion learns this device. Later observations estimate the upper tail.
    import numpy as np
    cut=int(.7*len(samples))
    forest=IsolationForest(n_estimators=48,random_state=17).fit(samples[:cut])
    calibration=-forest.score_samples(samples[cut:])
    return forest,float(np.quantile(calibration,.98))

def device_model(past,ctx):
    # Older samples lack socket lifecycle counters. Missing is not zero.
    fields=tuple(k for k in DEVICE_FIELDS if k in ctx and all(k in v for v in past[-160:]))
    def vector(v):
        return tuple(v[k] for k in fields)
    samples=tuple(vector(v) for v in past[-160:])
    forest,limit=device_fit(samples)
    score=float(-forest.score_samples([vector(ctx)])[0])
    return score,max(.5,limit),fields

def detect(history, model, related=None):
    last = history[-1]
    recent = [e for e in history if last.ts - e.ts <= 300]
    failures = sum(e.kind == "login_failed" for e in recent)
    features = dict(events=len(history), failures=failures, addresses=len({e.ip for e in history}),
                    megabytes=round(sum(e.size for e in history)/1e6, 2),
                    privileges=sum(e.kind == "privilege_change" for e in history))
    from statistics import median, pstdev
    related=related or history
    ctx=last.context or {}
    contexts=[e.context or {} for e in history]
    if last.source=="console":
        history=[e for e in history if (e.context or {}).get("layer") not in ("host","network")]
        features["events"]=len(history)
    gaps=[b.ts-a.ts for a,b in zip(history,history[1:])]
    duration=last.ts-history[0].ts if history else 0
    ids={v["object_id"] for v in contexts if v.get("object_id")}
    features.update(duration=round(duration,2),per_minute=round(len(history)*60/max(60,duration),2),
        gap_std=round(pstdev(gaps),3) if gaps else 0,objects=len(ids),
        endpoints=len({e.target for e in history if e.target}),
        denials=sum(v.get("status") in (401,403) for v in contexts),
        devices=len({v["device"] for v in contexts if v.get("device")}),
        protocols=len({v["protocol"] for v in contexts if v.get("protocol")}),
        ports=max([len({v["port"] for v in contexts if v.get("port")})]+[v.get("ports",0) for v in contexts]),
        destinations=max([len({v["destination"] for v in contexts if v.get("destination")})]+[v.get("destinations",0) for v in contexts]))
    signals = {}
    deviations={}
    classification={}
    detection = ctx.get("detection") if last.source == "gateway" else None
    if detection:
        features["sample_score"] = detection["score"]
        deviations["sample"] = detection
        if detection["alert"]:
            if detection["model"] == "infiltration9":
                signals["Possible infiltration pattern"] = 72
            else:
                signals["Suspicious HTTP request"] = 78
    if ctx.get("flow_features") and Path("flow.joblib").is_file():
        from benchmark import predict
        bundle=flow_bundle()
        rf,_,_,fields,rf_cut,iso_cut=bundle
        prob,known,novel,confidence,_=predict(bundle,[[ctx["flow_features"][k] for k in fields]])
        label=str(rf.classes_[prob[0].argmax()]) if prob.max()>=.60 else "Uncertain"
        classification=dict(category=label,vote=round(float(prob.max()),3),
            calibrated_attack_probability=round(float(confidence[0]),3),anomaly=round(float(novel[0]),3),
            anomaly_threshold=round(iso_cut,3),rf_threshold=round(rf_cut,3))
        features["flow_score"]=round(float(known[0]),4)
        if known[0]>rf_cut:
            signals["Flow · "+label]=90
        if novel[0]>iso_cut:
            signals["Unusual flow profile"]=76
    if last.kind=="defender_alert":
        win_eid=int(ctx.get("event_id") or 0) if last.source=="windows" else 0
        if win_eid==5001:
            signals["Windows Defender protection disabled"]=94
        elif win_eid==1117:
            signals["Windows Defender threat remediation"]=85
        elif win_eid==5007:
            signals["Windows Defender configuration changed"]=70
        else:
            signals["Windows Defender detection"]=98
    if last.kind=="privilege_change" and last.source=="windows":
        win_eid=int(ctx.get("event_id") or 0)
        if win_eid==1102:
            signals["Windows security audit log cleared"]=96
        elif win_eid==4720:
            signals["Windows local account created"]=75
        elif win_eid==4726:
            signals["Windows local account deleted"]=78
        elif win_eid==7045:
            signals["Windows service installed"]=72
        elif win_eid==4672:
            priv_recent=sum(1 for e in recent if e.source=="windows" and (e.context or {}).get("event_id")==4672)
            if priv_recent>=5:
                signals["Repeated Windows privilege assignments"]=76
        else:
            signals["Windows group membership changed"]=80
    if last.kind=="login_failed" and last.source=="windows" and int(ctx.get("event_id") or 0)==4740:
        signals["Windows account lockout detected"]=78
    if last.kind in ("snapshot","flow") and not ctx.get("flow_features"):
        past=[e.context for e in related[:-1] if e.kind==last.kind and e.context]
        features["baseline_samples"]=len(past)
        if last.source=="windows" and last.kind=="flow" and len(past)>=40:
            value,limit,columns=device_model(past,ctx)
            features.update(device_anomaly=round(value,4),device_limit=round(limit,4),
                            device_fields=len(columns))
            if value>limit:
                deviations["device_model"]=dict(score=round(value,4),threshold=round(limit,4))
                def deviation(field):
                    values=[v[field] for v in past[-160:]]
                    centre=median(values)
                    mad=median(abs(x-centre) for x in values)
                    return abs(ctx[field]-centre)/max(1,mad,centre*.05),centre
                for field in sorted(columns,key=lambda k:deviation(k)[0],reverse=True)[:3]:
                    distance,centre=deviation(field)
                    if distance:
                        deviations["context "+field]=dict(observed=ctx[field],median=centre)
                signals["Unusual device flow profile"]=72
        for field,floor in (("connections",40),("destinations",25),("ports",15),("started",25),("sent",50000000)):
            value=ctx.get(field,0)
            features[field]=value
            if len(past)>=20:
                values=[v.get(field,0) for v in past]
                centre=median(values)
                limit=centre+max(floor,8*median(abs(x-centre) for x in values))
                if value>limit:
                    deviations[field]=dict(observed=value,median=centre,threshold=limit)
                    signals["Above device baseline · "+field]=75
    if features["denials"]>=5:
        signals["Repeated authorization denials"]=80
    if len(ids)>=10:
        signals["Rapid object enumeration"]=83
    if len(history)>=30 and duration<60 and features["gap_std"]<.25:
        signals["Regular automated request burst"]=78
    if len({(e.context or {}).get("object_id") for e in related if (e.context or {}).get("object_id")})>=20 and len(ids)<10:
        signals["Gradual object enumeration"]=76
    if last.kind=="flow" and ctx.get("port") and features["ports"]>=20:
        signals["Unusual port diversity"]=75
    if last.kind=="login_failed" and last.source=="windows" and failures>=5:
        signals["Repeated host authentication failures"]=85
    # Rate changes alone are insufficient. Require repeated denied requests,
    # route switching and rapid exploration of distinct objects.
    actions=[e for e in recent if (e.context or {}).get("layer") in ("api","application")]
    if len(actions)>=12:
        pace=[b.ts-a.ts for a,b in zip(actions,actions[1:])]
        denied=sum(not e.authorized or (e.context or {}).get("status") in (403,429) for e in actions)
        transitions=sum(a.target!=b.target for a,b in zip(actions,actions[1:]))
        middle=len(pace)//2
        first,second=median(pace[:middle]),median(pace[middle:])
        if denied>=3 and transitions>=6 and len(ids)>=6 and max(first,second)>3*max(.01,min(first,second)):
            signals["Adaptive automation pattern"]=86
            deviations["automation"]=dict(denials=denied,transitions=transitions,
                initial_gap=round(first,3),later_gap=round(second,3))
    stage=0
    objects=set()
    for e in history:
        v=e.context or {}
        if e.kind=="logout":
            stage=0
        elif e.kind=="login_success":
            stage=1
            origin=v.get("device")
            objects.clear()
        elif stage==1 and (e.kind=="token_change" or (origin and v.get("device") and v["device"]!=origin)):
            stage=2
        elif stage==2 and v.get("object_id"):
            objects.add(v["object_id"])
            if len(objects)>=5:
                stage=3
        elif stage==3 and (e.kind=="privilege_change" or e.sensitive):
            stage=4
        elif stage==4 and e.kind=="download" and e.size>=1000000:
            signals["Login → context change → object burst → privileged access → transfer"]=99
    if not last.authorized:
        signals["Out-of-scope object access"] = 95
    if last.sensitive:
        signals["Sensitive action"] = 70
    if failures >= 5:
        signals["Repeated login failures"] = 75
    if features["addresses"] >= 4:
        signals["Rapid address changes"] = 65
    if features["megabytes"] >= 100:
        signals["Large data transfer"] = 70
    # Walk in event-time order. Each sequence requires a distinct later event.
    failed, signed_in, elevated = 0, False, False
    for event in history:
        if event.kind=="logout":
            failed,signed_in,elevated=0,False,False
        if event.kind == "login_failed" and last.ts-event.ts <= 300:
            failed += 1
        elif event.kind == "login_success":
            signed_in = True
            if failed >= 3 and last.ts-event.ts <= 300:
                signals["Failed attempts followed by access"] = 90
        elif event.kind == "privilege_change" and signed_in:
            elevated = True
        elif event.kind == "download" and elevated:
            signals["Access → elevation → download"] = 95
    ml = 0 if last.source=="windows" or last.kind in ("snapshot","flow") else anomaly(model, features)
    if classification:
        deviations["flow"]=classification
    if ml >= 70:
        signals["Unusual session behavior"] = ml
    score = min(100, max(signals.values(), default=ml) + 5 * max(0, len(signals)-1))
    return features, score, {"deviations":deviations, "layers":sorted({v.get("layer","application") for v in contexts}), "confidence":"strong" if ctx.get("session_id") or ctx.get("token_fingerprint") else "device" if ctx.get("device") else "actor + time", "signals": signals, "anomaly": ml, "trigger": last.id}

