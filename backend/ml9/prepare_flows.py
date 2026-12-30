"""Prepare verified CICIDS2018 CSVs. Use the original 15 columns for conservative grouping."""
from pathlib import Path
import csv,sys,hashlib,struct
import numpy as np
root=Path(sys.argv[1])
(root/'http9').mkdir(exist_ok=True)
check={'infil28':'f15e2a12304446058a0186c8ad67de2bd15735a9ba5c70c9a1f4c4242ab06771',
       'c18web':'b0534c5d7d8b41e03df71c6966c995d116a8ed28e61f377c8b14cdf5d28f4edf'}
extra=[0,1,9,10,11,13,14,15,22,23,24,25,26,27,28,29,30,31,36,37,40,41,42,43,49,50,52,67,68,69,70,71,75]
for n,digest in check.items():
    path=root/'datasets'/(n+'.csv')
    with path.open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()==digest
    data=bytearray()
    source=bytearray()
    labels=[]
    pack=struct.Struct('<33f')
    with path.open(encoding='utf-8-sig',newline='') as f:
        rows=csv.reader(f);head=next(rows)
        for r in rows:
            try:
                a=[float(r[j]) for j in [3,4,5,6,7,8,12,18,19,20,21,45,46,47,48]]
                if not all(0<=v<1e20 for v in a) or not r[-1].strip():continue
            except (ValueError,IndexError):continue
            source.extend(struct.pack('<15f',*a))
            labels.append(int(r[-1].strip().lower()!='benign'))
            data.extend(pack.pack(*[float(r[j]) for j in extra]))
    b=np.frombuffer(data,dtype='<f4').reshape(-1,33)
    print(n,b.shape,b.min(),np.isfinite(b).all(),flush=True)
    np.save(root/'http9'/(n+'-extra.npy'),b)

    x=np.frombuffer(source,dtype='<f4').reshape(-1,15)
    y=np.array(labels,dtype='i2')
    _,first,index=np.unique(x.view('V60').ravel(),return_index=True,return_inverse=True)
    index=index.ravel()
    conflict=np.zeros(len(first),bool)
    conflict[index[y!=y[first][index]]]=True
    np.savez(root/'http9'/(n+'.npz'),x=x,y=y,keep=first[~conflict])
