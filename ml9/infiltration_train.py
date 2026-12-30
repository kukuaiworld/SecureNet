"""CIC-IDS2018 two-day development split. Apply guards before tuning."""
from ml9.export import *
from request_model import flow_inputs,probability,extended
import sys
root=Path(sys.argv[1])
def data():
    seen=set()
    for n in ('infil28','c18web'):
        with np.load(root/'http9'/(n+'.npz')) as d:
            x=d['x'];y=d['y']!=0;k=np.sort(d['keep'])
        k=k[k%4096>=96]
        k=k[np.fromiter((row.tobytes() not in seen for row in x[k]),bool)]
        seen.update(row.tobytes() for row in x[k])
        file=root/'http9'/(n+'-prior.npy')
        prior=np.load(file) if file.exists() else np.zeros(len(x),dtype=bool)
        extra=np.load(root/'http9'/(n+'-extra.npy'))
        assert len(extra)==len(x)
        yield np.column_stack([flow_inputs(x)[k],extended(extra[k])]),y[k],prior[k],k//4096%10

def train():
    sets=list(data())
    x,y=[np.concatenate([s[i][s[3]<6] for s in sets]) for i in (0,1)]
    best=-100
    for depth in (4,7):
        m=fit(x,y,depth=depth)
        valid=[(b[j],p[j],m.predict_proba(a[j])[:,1]) for a,b,p,g in sets for j in [(g>=6)&(g<8)]]
        for t in np.arange(.05,.91,.025):
            scores=[]
            for b,p,q in valid:
                stats=report(b,q>=t)
                scores.append(stats['f1']+.35*stats['recall']-4*max(0,stats['fp']/max(1,len(b)-sum(b))-.025))
            if np.mean(scores)>best:
                chosen=m,t;best=np.mean(scores)
    m,t=chosen
    export(m,t,'infiltration9.json')
    model=json.loads(Path('infiltration9.json').read_text())
    result={}
    for n,(a,b,p,g) in zip(('infil28','c18web'),sets):
        j=g>=8
        q=m.predict_proba(a[j])[:,1]
        assert np.allclose(q[:100],[probability(model,v) for v in a[j][:100]],atol=1e-5)
        result[n]=dict(v6=report(b[j],p[j]),specialist=report(b[j],q>=t),combined=report(b[j],p[j]|(q>=t)))
        if not (root/'http9'/(n+'-prior.npy')).exists():
            result[n].pop('v6')
            result[n].pop('combined')
        print(n,t,result[n])
    (root/'http9/infiltration.json').write_text(json.dumps(result,indent=2))
if __name__=='__main__':train()
