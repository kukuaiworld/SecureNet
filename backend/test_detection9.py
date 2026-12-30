from test_http_security import _base_env, _run_isolated
from detection_input import inspect_sample


def test_normal_inputs():
    for path in ('/', '/search?q=books','/products?sort=price','/catalog?item=123',
                 '/search?q=blue%20shoes','/docs/getting-started'):
        assert not inspect_sample({'target':path})['alert']
    assert not inspect_sample({'target':'/search','form':'{"q":"books"}'})['alert']
    raw = 'GET /search?q=books HTTP/1.1\r\nHost: sample.invalid\r\n\r\n'
    assert inspect_sample({'request':raw}) == inspect_sample({'target':'/search?q=books'})
    assert not inspect_sample({'parameter':'books'})['alert']


def test_scoring_and_incident(tmp_path):
    _run_isolated("""
        from fastapi.testclient import TestClient
        from datetime import datetime,timezone
        from sqlalchemy import select
        import api,worker,db
        header={'x-source-key':'h'*32}
        with TestClient(api.app) as c:
            path='/api/http/score'
            assert c.post(path,json={}).status_code==403
            assert c.post(path,headers=header,json={'target':'/search?q=books'}).json()['alert'] is False
            assert c.post(path,headers=header,json={'target':'/','cookie':'private'}).status_code==422
            flow={'rows':[[0]*15 for _ in range(96)],'extra':[0]*33}
            assert c.post(path,headers=header,json=flow).json()['model']=='infiltration9'
            negative=dict(flow,extra=[-2]*33)
            assert c.post(path,headers=header,json=negative).status_code==422
            assert c.post(path,headers=header,json={'rows':[],'extra':[]}).status_code==422
            event=dict(external='http-test',actor='test9',ts=datetime.now(timezone.utc).isoformat(),
                       ip='192.0.2.9',kind='access',target='search',
                       sample={'target':'/search?q=%3Cscript%3Ealert%281%29%3C%2Fscript%3E'})
            path='/api/events'
            res=c.post(path,headers=header,json=event)
            assert res.status_code==202,res.text
            assert c.post(path,headers=header,json=event).json()['duplicate']
            assert c.post(path,headers=header,json=dict(event,sample={'target':'/'})).status_code==409
            assert c.post(path,headers=header,json=dict(event,context={'detection':{}})).status_code==422
            network=dict(event, external='network-test', actor='sensor', kind='flow',
                         sample=flow, context={'layer':'network'})
            assert c.post(path,headers=header,json=network).status_code==202
            while worker.step():
                pass
            with db.engine.connect() as conn:
                row=conn.execute(select(db.events).where(db.events.c.external=='http-test')).one()
                assert 'script%' not in str(row) and row.context['detection']['alert']
                net=conn.execute(select(db.events).where(db.events.c.external=='network-test')).one()
                assert net.context['detection']['model']=='infiltration9'
                assert 'sample_score' in net.features and 'rows' not in net.context
                case=conn.execute(select(db.cases).where(db.cases.c.actor=='test9')).one()
                assert 'Suspicious HTTP request' in case.evidence['signals']
            token=c.get('/api/csrf').json()['csrf']
            result=c.post('/api/login',json={'role':'analyst','password':'analyst-http-sec-password-1'},
                          headers={'X-CSRF-Token':token})
            assert result.status_code==200,result.text
            assert any(i['actor']=='test9' for i in c.get('/api/dashboard').json()['incidents'])
    """,_base_env(tmp_path))


def test_flow_features_are_independent_of_prefix():
    import numpy as np
    from request_model import flow_inputs
    x=np.random.default_rng(72).integers(0,10000,(5000,15))
    x[:,11:]=0
    x[4500:,2]=17
    np.testing.assert_array_equal(flow_inputs(x)[-1],flow_inputs(x[-96:])[-1])
