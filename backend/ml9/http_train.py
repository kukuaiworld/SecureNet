"""Run from repo root with python -m ml9.http_train DATA_DIR [--test]."""
import csv,io,sys,zipfile,json,hashlib
from pathlib import Path
import numpy as np
import pyarrow.parquet as pq
from request_model import EVIDENCE,normalize,parts,vector,classify,probability,bundle
from ml9.export import fit,export,report

root=Path(sys.argv[1])
raw=root/'http8'
(root/'http9').mkdir(exist_ok=True)

def records(name):
    if name in ('train','validation'):
        for r in pq.read_table(raw/(name+'.parquet')).to_pylist():
            yield parts(r['request']),int(r['label']!=0)
    elif name=='waf':
        for r in pq.read_table(root/'http9/ai.parquet').to_pylist():
            msg=r['text'].replace('\r','')
            headers,_,body=msg.partition('\n\n')
            line=headers.split('\n',1)[0]
            assert r['label'] in ('benign','malicious')
            yield parts(line.partition(' ')[2].rsplit(' HTTP/',1)[0],body),int(r['label']=='malicious')
    elif name=='fwaf':
        with zipfile.ZipFile(root/'http9/fwaf.zip') as z:
            for y,f in enumerate(['goodqueries.txt','badqueries.txt']):
                for line in z.open(f):
                    yield parts(line.decode('utf8','replace').strip()),y
    else:
        filename=dict(csic='csic_database.csv',sql='SQLiV3.csv',xss='XSS_dataset.csv',params='payload_full.csv')[name]
        with zipfile.ZipFile(raw/(name+'.zip')) as z:
            data=z.read(filename)
        try:text=data.decode('utf-8-sig')
        except UnicodeDecodeError:text=data.decode('latin1')
        for r in csv.DictReader(io.StringIO(text)):
            if name=='csic':
                yield parts(r['URL'].split(' HTTP/')[0],r['content'].strip()),int(r['classification'])
            elif name=='params':
                yield (normalize(r['payload']),),int(r['label']=='anom')
            elif r['Label'] in ('0','1') and r['Sentence'] and not r.get(None) and (name!='sql' or not r.get('')):
                yield (normalize(r['Sentence']),),int(r['Label'])

def digest(k):
    return hashlib.sha256(json.dumps(k).encode()).hexdigest()

def clean(name,seen):
    data={};bad=set();total=0
    for k,y in records(name):
        total+=1
        if not any(k) or digest(k) in seen:continue
        if k in data and data[k]!=y:bad.add(k)
        data[k]=y
    for k in bad:data.pop(k)
    seen.update(map(digest,data))
    print(name,total,len(data),'conflicts',len(bad),flush=True)
    return data

def matrix(d):
    return np.asarray([vector(k) for k in d],dtype='f'),np.array(list(d.values()))

def train():
    seen=set();tr=[];va=[]
    for name in ('csic','train','params','sql','xss','validation'):
        data=clean(name,seen)
        if name=='validation':
            va.append(matrix(data));continue
        x,y=matrix(data)
        mask=np.array([int(digest(k)[:6],16)%5==0 for k in data])
        tr.append((x[~mask],y[~mask]))
        va.append((x[mask],y[mask]))
    # Fwaf query samples are development data for the revised model.
    import random
    rng=random.Random(87)
    fw=clean('fwaf',seen)
    keys=list(fw)
    rng.shuffle(keys)
    sample=[k for k in keys if fw[k]][:30000]+[k for k in keys if not fw[k]][:65000]
    x,y=matrix({k:fw[k] for k in sample})
    mask=np.array([int(digest(k)[:6],16)%5==0 for k in sample])
    tr.append((x[~mask],y[~mask]))
    va.append((x[mask],y[mask]))
    # Group by path. Keep the final fifth out of model fitting and threshold selection.
    data=clean("waf",seen.copy())
    paths=np.array([int(digest(k[0])[:6],16)%5 for k in data])
    x,y=matrix(data)
    tr.append((x[paths>=2],y[paths>=2]))
    va.append((x[paths==1],y[paths==1]))
    x,y=map(np.concatenate,zip(*tr))
    m=fit(x,y,depth=6)
    decisions=[]
    for x,y in va:
        p=m.predict_proba(x)[:,1]
        p[~x[:,list(EVIDENCE)].any(axis=1)]=0
        decisions.append((y,p))
    def quality(cut):
        a=[report(y,p>=cut) for y,p in decisions]
        return np.mean([v['f1'] for v in a])-0.32*np.mean([v['fp']/max(1,v['n']-v['tp']-v['fn']) for v in a])
    cut=max(np.arange(.15,.95,.025),key=quality)
    export(m,cut,'request9.json')
    model=bundle('request9')
    for x,y in va:
        assert np.allclose(m.predict_proba(x[:100])[:,1],[probability(model,v) for v in x[:100]],atol=1e-5)
    (root/'http9/seen.json').write_text(json.dumps(sorted(seen)))
    stats=[report(y,p>=cut) for y,p in decisions]
    (root/'http9/validation.json').write_text(json.dumps(stats,indent=2))
    print(cut,stats)

def test():
    seen=set(json.loads((root/'http9/seen.json').read_text()))
    result={}
    for name in ['waf']:
        d=clean(name,seen.copy())
        def evaluate(keys):
            return report(np.array([d[k] for k in keys]),np.array([classify(k)['alert'] for k in keys]))
        result[name]=evaluate([k for k in d if int(digest(k[0])[:6],16)%5==0])
        print(name,result[name],flush=True)
        (root/'http9/results.json').write_text(json.dumps(result,indent=2))
if __name__=='__main__':
    test() if '--test' in sys.argv else train()
