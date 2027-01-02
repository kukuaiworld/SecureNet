import React,{useState,useEffect} from 'react'
import {createRoot} from 'react-dom/client'
import {ShieldCheck,Eye,EyeOff,ArrowRight,LockKeyhole,Radio,Inbox,Boxes,ScrollText,LogOut,ChevronRight,Search,X,RefreshCw,Flag,Activity,Layers,TriangleAlert,HardDrive} from 'lucide-react'
import './style.css'

const time=t=>new Date(t*1000).toLocaleString(undefined,{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit'})
let csrfToken=''
async function ensureCsrf(){
  const r=await fetch('/api/csrf',{credentials:'same-origin'})
  if(!r.ok)throw Error('Unable to initialize security token')
  const d=await r.json()
  if(d.csrf)csrfToken=d.csrf
}
async function api(path,body){
  if(body!==undefined&&path==='login')await ensureCsrf()
  const headers=body===undefined?{}:{'Content-Type':'application/json','X-CSRF-Token':csrfToken}
  const response=await fetch('/api/'+path,body===undefined?{}:{method:'POST',headers,body:JSON.stringify(body)})
  if(response.status===401 && path!=='login')return null
  let data={}
  try{data=await response.json()}catch{}
  if(!response.ok){
    const rawRetry=Number(response.headers.get('Retry-After'))
    const retryAfter=Number.isFinite(rawRetry)&&rawRetry>0?Math.min(60,Math.ceil(rawRetry)):0
    let message=typeof data.detail==='string'?data.detail:'Check the form and try again'
    if(response.status===429&&retryAfter)message+=' (retry in '+retryAfter+'s)'
    if(response.status===413)message='Payload too large'
    const err=Error(message)
    err.status=response.status
    err.retryAfter=retryAfter
    throw err
  }
  if(path==='logout')csrfToken=''
  else if(data.csrf)csrfToken=data.csrf
  return data
}
function Brand(){
  return <strong className="brand"><svg width="32" height="34" viewBox="0 0 32 34" aria-hidden="true"><path fill="currentColor" d="M16 0 30 7v7L16 7 2 14V7Zm-1 11 15 7v7L15 18 2 24v-7Z"/><path fill="currentColor" d="m6 26 9-4 11 5-10 7Z"/></svg>Sentinel</strong>
}

function Landscape(){
  // Draw a fixed wireframe surface, independent of monitoring data.
  const lines=Array.from({length:82},(_,i)=>{
    const z=i/81
    const point=x=> {
      const hill=(center,width)=>Math.exp(-(((x-center)/width)**2))
      const y=465+z*355-245*hill(510-450*z,175)-190*hill(20+770*z,150)+30*Math.sin(x/115+z*7)
      return x+','+y.toFixed(1)
    }
    return 'M'+Array.from({length:101},(_,j)=>point(j*8-40)).join(' L')
  })
  return <div className="landscape" aria-hidden="true">
    <svg viewBox="0 0 720 850" preserveAspectRatio="xMidYMid slice">
      <defs>
        <linearGradient id="ink" x2="0" y2="1"><stop stopColor="#101f39"/><stop offset="1" stopColor="#193f75"/></linearGradient>
        <linearGradient id="edge"><stop stopColor="#5078b8"/><stop offset=".45" stopColor="#a7cfff"/><stop offset="1" stopColor="#437fda"/></linearGradient>
        <pattern id="grid" width="44" height="44" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1" fill="#8fb1db" opacity=".34"/></pattern>
      </defs>
      <rect width="720" height="850" fill="url(#ink)"/><rect width="720" height="850" fill="url(#grid)"/>
      {lines.map((line,i)=><path key={i} d={line+' V950 H-40 Z'} fill="url(#ink)" stroke="url(#edge)" strokeWidth=".9" strokeOpacity={.85-i*.006}/>)}
    </svg>
  </div>
}

function Login({run,busy}){
  const [show,toggle]=useState(false)
  return <main className="login">
    <div className="access"><Brand/>
      <form onSubmit={e=>{e.preventDefault();run('login',Object.fromEntries(new FormData(e.target)))}}>
        <h1>Sign in</h1><p>Access your security operations workspace.</p>
        <label htmlFor="role">Account role</label>
        <select id="role" name="role" autoComplete="username">
          <option value="viewer">Viewer</option><option value="analyst">Analyst</option><option value="admin">Administrator</option>
        </select>
        <label htmlFor="password">Password</label>
        <div className="password"><input id="password" name="password" autoComplete="current-password" required type={show?'text':'password'}/>
          <button className="quiet" type="button" aria-label={show?'Hide password':'Show password'} onClick={()=>toggle(!show)}>{show?<EyeOff/>:<Eye/>}</button>
        </div>
        <button type="submit" disabled={busy}>{busy?'Signing in…':'Sign in'}<ArrowRight/></button>
      </form>
      <footer><LockKeyhole/> Authorized users only</footer>
    </div><Landscape/>
  </main>
}
function History({list}){
  return <div className="history">{list.map(a=><article key={a.id}><small>{time(a.ts)} · {a.who}</small><b>{a.action} · {a.target.slice(0,8)}</b>{a.note}</article>)}</div>
}
const severity=n=>n>=90?'High':n>=75?'Elevated':'Moderate'
const readable=k=>k.replaceAll('_',' ').replace(/^./,c=>c.toUpperCase())
function explanation(row){
  const signals=row.evidence.signals||{}
  const stats=row.features||{}
  if('Access → elevation → download' in signals)
    return 'A successful sign-in was followed by a privilege change and a download. Check whether the user expected both actions.'
  if('Suspicious HTTP request' in signals)
    return 'The web model flagged a request as suspicious. Check the request path and the account that sent it.'
  if('Failed attempts followed by access' in signals)
    return 'A sign-in succeeded after several failed attempts. Confirm that the account owner signed in.'
  if('Repeated login failures' in signals)
    return `There were ${stats.failures||'multiple'} failed sign-ins. Check whether they came from a familiar device.`
  const metric=Object.entries(row.evidence.deviations||{}).find(([,v])=>v?.observed!=null&&v.threshold!=null&&v.observed>v.threshold)
  if(metric)return `${readable(metric[0])} reached ${metric[1].observed}, above the device threshold of ${metric[1].threshold}. Check for an expected change in activity.`
  return 'Check the activity below against what you expect from this account or device before making a decision.'
}
function Measurement({values}){
  return <dl className="measure">{Object.entries(values||{}).map(([k,v])=><div key={k}><dt>{readable(k)}</dt><dd>{v!==null&&typeof v==='object'?JSON.stringify(v):String(v??'—')}</dd></div>)}</dl>
}
function Drawer({row,close,run,role}){
  const [detail,set]=useState(null)
  useEffect(()=>{let mounted=true;api('incidents/'+row.id).then(x=>mounted&&set(x)).catch(e=>set({error:e.message}));return()=>{mounted=false}},[row.id,row.ts,row.status,row.score])
  const signals=Object.entries(row.evidence.signals||{}).sort((a,b)=>b[1]-a[1])
  const [view,show]=useState('Summary')
  const resolved=['benign','malicious'].includes(row.status)
  return <div className="shade" onClick={close}><aside role="dialog" aria-label="Incident details" onClick={e=>e.stopPropagation()}>
    <button autoFocus className="quiet right" onClick={close} aria-label="Close"><X/></button>
    <small>Incident #{row.id.slice(0,8)} · {time(row.ts)}</small>
    <h2>{row.title}</h2>
    <div className="caseMeta"><b className={'risk '+severity(row.score)}>{severity(row.score)} risk · {row.score}/100</b>{readable(row.status)}
      {row.evidence.synthetic&&<span className="testTag">Test event</span>}</div>
    <p>{row.actor} · {readable(row.source)}</p>
    <div className="caseTabs">{['Summary','Timeline','Review'].map(name=><button key={name} aria-pressed={view===name} onClick={()=>show(name)}>{name}</button>)}</div>
    <div hidden={view!=='Summary'}>
      <article className="why"><b>Why this was flagged</b>{explanation(row)}</article>
      {row.evidence.synthetic&&<small>Simulated activity. Excluded from training labels.</small>}
      <h3>Detection signals</h3>
      <small>Each score is out of 100. The overall risk combines these signals.</small>
      {signals.map(([k,v])=><div className="line" key={k}>{k}<b>{v}</b></div>)}
      {!signals.length&&<p>{row.title}</p>}
      <details><summary>Technical details</summary>
        <Measurement values={{source:row.source,linked_by:row.evidence.link_basis||row.evidence.confidence||'actor + time',layers:row.evidence.layers?.join(', '),...(row.source!=='windows'?{isolation_forest:row.evidence.anomaly,model_version:row.version}:{})}}/>
        {Object.entries(row.evidence.deviations||{}).map(([k,v])=><div key={k}><h3>{readable(k)}</h3><Measurement values={v}/></div>)}
        <h3>Session measurements</h3><Measurement values={row.features}/>
      </details>
      <button className="seeTimeline" onClick={()=>show('Timeline')}>View event timeline <ArrowRight/></button>
    </div>
    <div hidden={view!=='Timeline'}><h3>Event timeline {detail?.events&&'('+detail.events.length+')'}</h3>
      {detail?.error||(!detail?'Loading…':detail.events.length?detail.events.map(e=><article key={e.id}>
        <small>{time(e.ts)} · {e.ip}</small><b>{readable(e.kind)} {e.id===row.evidence.trigger&&<span className="testTag">Trigger</span>}</b>
        {[e.context?.layer,e.target,!e.authorized&&'out of scope',e.sensitive&&'sensitive',e.size>0&&e.size+' bytes'].filter(Boolean).join(' · ')}
      </article>):'No events available.')}
    </div>
    <div hidden={view!=='Review'}>
    {!resolved&&<form onSubmit={e=>{
      e.preventDefault();const {action,note}=Object.fromEntries(new FormData(e.target))
      const flag=['suspicious','looks legitimate'].includes(action)
      run('incidents/'+row.id,flag?{action:'flagged',opinion:action,note}:{action,note},close)
    }}><h3>Review</h3>{role==='viewer'&&row.status!=='open'?<p>{row.status==='flagged'?'Awaiting analyst review':'Already triaged by analyst'}</p>:<>
    <select name="action" aria-label="Decision">{row.status==='open'&&<><option value="suspicious">Flag · Suspicious</option><option value="looks legitimate">Flag · Looks legitimate</option></>}
    {role!=='viewer'&&['malicious','benign','inconclusive'].filter(v=>v!==row.status).map(v=><option key={v} value={v}>Verify · {v}</option>)}</select>
    <textarea required minLength={3} maxLength={500} name="note" placeholder="Explain your decision"/><small>Confirmed malicious and benign decisions are final.</small><button>Save review</button></>}</form>}
    {resolved&&<p>Final decision · {readable(row.status)}</p>}
    {detail?.history?.length>0&&<><h3>Review history</h3><History list={detail.history}/></>}
    </div>
  </aside></div>
}
function Pulse({data,hours,range,go}){
  const [hover,point]=useState(null)
  const {counts,clock:end,incidents}=data
  const at=i=>new Date((end-(24-i)*data.hours*150)*1000).toLocaleTimeString([], {hour:'2-digit',minute:'2-digit',hour12:false})
  const total=counts.reduce((a,b)=>a+b,0)
  const peak=Math.max(...counts,1)
  const groups=[['High',90,101],['Elevated',75,90],['Moderate',65,75]].map(([label,min,max])=>[label,incidents.filter(i=>i.score>=min&&i.score<max).length])
  return <div className="charts"><section><div className="line"><h2>Event activity</h2><div className="switch">{[1,6,24].map(h=><button key={h} aria-pressed={h===hours} onClick={()=>range(h)}>{h}h</button>)}</div></div>
  <small>{hover===null?total+' events in the last '+data.hours+'h':at(hover)+' – '+at(hover+1)+' · '+counts[hover]+' events'}</small>
  <div className="bars">{counts.map((n,i)=><button key={i} aria-label={at(i)+' · '+n+' events'} onFocus={()=>point(i)} onBlur={()=>point(null)} onMouseEnter={()=>point(i)} onMouseLeave={()=>point(null)} onClick={()=>go('Events', 'all', [end-(24-i)*data.hours*150,end-(23-i)*data.hours*150])}><i style={{height:n?100*n/peak+'%':2,opacity:n?1:.3}}/></button>)}</div>
  <div className="line">{[0,6,12,18,24].map(i=><small key={i}>{at(i)}</small>)}</div></section>
  <section><h2>Risk levels</h2><small>Choose a level to filter the incident list</small>
    <div className="split">{groups.map(([k,n],idx)=><button key={k} className={k} onClick={()=>go('Incidents',k)}>
      {k}<span>{['90–100','75–89','65–74'][idx]}</span><b>{n}</b><ChevronRight/>
    </button>)}</div></section></div>
}
function WindowsBridge({role,data,visible,online,offline}){
  const admin=role==='admin'
  const [info,setInfo]=useState({bridge_port:null,receipt_key_fingerprint:null,devices:[],delivery_history:[]})
  const [bridgeStatus,setBridgeStatus]=useState(null)
  const [bridgeToken,setBridgeToken]=useState('')
  const [connectedId,setConnectedId]=useState('')
  const [pairingCode,setPairingCode]=useState('')
  const [approvalCode,setApprovalCode]=useState('')
  const [mode,setMode]=useState('idle') // idle | pairing | reconnecting
  const [connState,setConnState]=useState('Disconnected')
  const [message,setMessage]=useState('')
  const [permStatus,setPermStatus]=useState('unknown')
  const [working,setWorking]=useState(false)
  const port=info.bridge_port
  const bridgeUrl=port?'http://127.0.0.1:'+port:''

  async function refreshDevices(){
    try{
      const res=await api('devices')
      if(res)setInfo(res)
    }catch{}
  }
  useEffect(()=>{if(visible||admin&&!port)refreshDevices()},[visible,admin,data?.clock?Math.floor(data.clock/10):0])
  useEffect(()=>{
    let mounted=true
    async function checkPerm(){
      if(!navigator?.permissions?.query){if(mounted)setPermStatus('unsupported');return}
      for(const name of ['local-network-access','loopback-network']){
        try{
          const res=await navigator.permissions.query({name})
          if(mounted)setPermStatus(res.state)
          return
        }catch{}
      }
      if(mounted)setPermStatus('prompt')
    }
    checkPerm()
    return()=>{mounted=false}
  },[])

  async function bridgeFetch(path,options={}){
    if(!bridgeUrl)throw Error('Bridge port configuration unavailable. Refresh status.')
    const headers={...(options.headers||{})}
    if(bridgeToken&&!options.skipAuth)headers['X-Bridge-Token']=bridgeToken
    try{
      const response=await fetch(bridgeUrl+path,{
        ...options,headers,credentials:'omit',redirect:'error',cache:'no-store',
      })
      let body={}
      try{body=await response.json()}catch{}
      if(!response.ok){
        const err=Error(typeof body.detail==='string'?body.detail:'Bridge request failed')
        err.status=response.status
        throw err
      }
      return body
    }catch(e){
      if(e instanceof TypeError){
        const err=Error('Local bridge unreachable on '+bridgeUrl+'. Ensure start-cloud-monitor.cmd is running, allow Local Network Access in Chrome/Edge if prompted, and verify BRIDGE_TRUSTED_ORIGINS includes '+location.origin+'.')
        err.network=true
        throw err
      }
      throw e
    }
  }

  async function refreshBridgeStatus(){
    await refreshDevices()
    if(!bridgeToken){setMessage('No active bridge session. Pair or reconnect to query the local bridge.');return}
    try{
      const st=await bridgeFetch('/status')
      setBridgeStatus(st)
      setMessage('Status refreshed · '+new Date().toLocaleTimeString())
    }catch(e){
      if(e.status===401){setBridgeToken('');setConnState('Session expired')}
      setMessage(e.message)
    }
  }

  async function startPairing(){
    if(working)return
    setWorking(true);setMessage('')
    try{
      const res=await api('devices/pairing',{})
      if(!res)throw Error('Session expired. Sign in again.')
      setPairingCode(res.pairing_code||'')
      setApprovalCode('')
      setMode('pairing')
      setMessage('Enter the local approval code shown in the start-cloud-monitor.cmd console window.')
    }catch(e){setMessage(e.message)}finally{setWorking(false)}
  }

  const attempted=React.useRef(false)
  const mounted=React.useRef(true)
  useEffect(()=>()=>{mounted.current=false},[])
  useEffect(()=>{
    if(!admin||!port||attempted.current||working||bridgeToken||mode!=='idle')return
    attempted.current=true
    completePairing()
  },[port,admin])

  async function completePairing(e){
    e?.preventDefault()
    if(working||!admin||(e&&(!approvalCode.trim()||!pairingCode)))return
    setWorking(true);setMessage('')
    let issuedToken=''
    try{
      const post=(path,body)=>bridgeFetch(path,{
        method:'POST',skipAuth:true,
        headers:{'Content-Type':'application/json'},
        body:JSON.stringify(body),signal:AbortSignal.timeout(12000)
      })
      let code=pairingCode, pair
      if(e){
        pair=await post('/pair',{approval_code:approvalCode.trim()})
      }else{
        const {challenge}=await post('/auto',{auto:'challenge'})
        if(!challenge||!mounted.current)return
        const ticket=await api('devices/auto',{challenge})
        if(!ticket||!mounted.current)return
        code=ticket.pairing_code
        pair=await post('/auto',{proof:ticket.proof})
      }
      issuedToken=pair.bridge_token
      if(!mounted.current)throw Error('Signed out')
      const confirmed=await api('devices/confirm',{
        pairing_code:code,
        device_id:pair.device_id,
        label:pair.device_label||'Windows PC',
        bridge_token:pair.bridge_token,
        paired_origin:location.origin,
      })
      if(!confirmed)throw Error('Session expired. Sign in again.')
      await fetch(bridgeUrl+'/pair/complete',{
        method:'POST',credentials:'omit',redirect:'error',cache:'no-store',
        headers:{'Content-Type':'application/json','X-Bridge-Token':pair.bridge_token},
        body:JSON.stringify({
          device_id:confirmed.device_id,
          key_version:confirmed.key_version,
          receipt_public_key:confirmed.receipt_public_key,
          paired_origin:confirmed.paired_origin,
          session_expires_at:confirmed.session_expires_at,
        }),
      }).then(async r=>{if(!r.ok){const d=await r.json().catch(()=>({}));throw Error(d.detail||'Bridge pairing finalization failed')}})
      setBridgeToken(pair.bridge_token)
      setConnectedId(confirmed.device_id)
      setConnState('Connected')
      setMode('idle')
      setMessage('')
      issuedToken=''
      await refreshDevices()
    }catch(err){
      if(issuedToken)await fetch(bridgeUrl+'/disconnect',{method:'POST',credentials:'omit',redirect:'error',cache:'no-store',headers:{'X-Bridge-Token':issuedToken}}).catch(()=>{})
      setMessage(!e&&err.network?'Start the Windows agent on this PC, then try again.':err.message)
    }finally{
      setPairingCode('')
      setApprovalCode('')
      setWorking(false)
    }
  }

  async function completeReconnect(e){
    e.preventDefault()
    if(working||!approvalCode.trim())return
    setWorking(true);setMessage('')
    let issuedToken=''
    try{
      const pair=await bridgeFetch('/pair',{
        method:'POST',skipAuth:true,
        headers:{'Content-Type':'application/json'},
        body:JSON.stringify({approval_code:approvalCode.trim()}),
      })
      issuedToken=pair.bridge_token
      const rotated=await api('devices/'+pair.device_id+'/rotate',{bridge_token:pair.bridge_token})
      if(!rotated)throw Error('Session expired. Sign in again.')
      await fetch(bridgeUrl+'/pair/complete',{
        method:'POST',credentials:'omit',redirect:'error',cache:'no-store',
        headers:{'Content-Type':'application/json','X-Bridge-Token':pair.bridge_token},
        body:JSON.stringify({
          device_id:rotated.device_id,
          key_version:rotated.key_version,
          receipt_public_key:rotated.receipt_public_key,
          paired_origin:rotated.paired_origin,
          session_expires_at:rotated.session_expires_at,
        }),
      }).then(async r=>{if(!r.ok){const d=await r.json().catch(()=>({}));throw Error(d.detail||'Bridge rotation failed')}})
      setBridgeToken(pair.bridge_token)
      setConnectedId(rotated.device_id)
      setConnState('Connected')
      setMode('idle')
      setMessage('Device reconnected with rotated session credentials.')
      issuedToken=''
      await refreshDevices()
    }catch(err){
      if(issuedToken)await fetch(bridgeUrl+'/disconnect',{method:'POST',credentials:'omit',redirect:'error',cache:'no-store',headers:{'X-Bridge-Token':issuedToken}}).catch(()=>{})
      setMessage(err.message)
    }finally{
      setApprovalCode('')
      setWorking(false)
    }
  }

  async function disconnect(deviceId){
    if(working)return
    setWorking(true);setMessage('')
    try{
      if(deviceId)await api('devices/'+deviceId+'/revoke',{})
      if(bridgeToken)await bridgeFetch('/disconnect',{method:'POST'}).catch(()=>{})
      setBridgeToken('')
      setConnState('Disconnected')
      setBridgeStatus(null)
      setMessage('Bridge session disconnected. Pairing and queued events remain intact.')
      await refreshDevices()
    }catch(e){setMessage(e.message)}finally{setWorking(false)}
  }

  async function unpair(deviceId){
    if(working||!deviceId)return
    setWorking(true);setMessage('')
    try{
      await api('devices/'+deviceId+'/unpair',{})
      if(bridgeToken)await bridgeFetch('/unpair',{method:'POST'}).catch(()=>{})
      setBridgeToken('')
      setConnectedId('')
      setBridgeStatus(null)
      setConnState('Unpaired')
      setMessage('Device unpaired and local credentials cleared.')
      await refreshDevices()
    }catch(e){setMessage(e.message)}finally{setWorking(false)}
  }

  useEffect(()=>{
    if(!bridgeToken||!connectedId)return
    const control=new AbortController()
    let timer,backoff=0
    async function poll(){
      let wait=5000
      try{
        const res=await fetch(bridgeUrl+'/samples',{
          headers:{'X-Bridge-Token':bridgeToken},
          signal:control.signal,credentials:'omit',redirect:'error',cache:'no-store',
        })
        if(res.status===401){setBridgeToken('');setConnState('Session expired');completePairing();return}
        if(res.status===403){setBridgeToken('');setConnState('Disconnected');setMessage('Another session may be monitoring this PC.');return}
        if(!res.ok){const d=await res.json().catch(()=>({}));throw Object.assign(Error(d.detail||'Bridge error'),{status:res.status})}
        const payload=await res.json()
        const batch=payload.events||[]
        const st=payload.status||{}
        setBridgeStatus(st)
        let pendingIds=batch.map(item=>item.external)
        try{
          const telStatus={
            pending_count:st.pending_count||0,
            retry_count:st.retry_count||0,
            failed_count:st.failed_count||0,
            queue_capacity:st.queue_capacity||0,
            security_log:Boolean(st.security_log),
            defender_log:Boolean(st.defender_log),
          }
          if(st.channel_status&&Object.keys(st.channel_status).length)telStatus.channel_status=st.channel_status
          if(typeof st.in_event_log_readers==='boolean')telStatus.in_event_log_readers=st.in_event_log_readers
          if(st.last_collection_ts)telStatus.last_collection_ts=st.last_collection_ts
          if(st.collected_events!=null)telStatus.collected_events=st.collected_events
          if(st.host_telemetry&&typeof st.host_telemetry==='object')telStatus.host_telemetry=st.host_telemetry
          const encoder=new TextEncoder()
          const maxBytes=245760
          const baseBytes=encoder.encode(JSON.stringify({device_id:connectedId,bridge_token:bridgeToken,status:telStatus,events:[]})).length
          const sendBatch=[]
          let usedBytes=baseBytes
          for(const item of batch){
            const itemBytes=encoder.encode(JSON.stringify(item)).length+1
            if(sendBatch.length&&usedBytes+itemBytes>maxBytes)break
            sendBatch.push(item)
            usedBytes+=itemBytes
          }
          pendingIds=sendBatch.map(item=>item.external)
          if(control.signal.aborted)return
          const uploaded=await api('windows',{
            device_id:connectedId,
            bridge_token:bridgeToken,
            status:telStatus,
            events:sendBatch,
          })
          if(!uploaded){setBridgeToken('');setConnState('Session expired');return}
          if(uploaded.receipt){
            const ackRes=await fetch(bridgeUrl+'/ack',{
              method:'POST',signal:control.signal,credentials:'omit',redirect:'error',cache:'no-store',
              headers:{'Content-Type':'application/json','X-Bridge-Token':bridgeToken},
              body:JSON.stringify({receipt:uploaded.receipt}),
            })
            if(ackRes.ok){const ackJson=await ackRes.json();setBridgeStatus(prev=>({...prev,...ackJson}))}
          }
          backoff=0
          setConnState('Connected')
          setMessage(uploaded.rejected?.length?uploaded.rejected.length+' events rejected':'')
        }catch(apiErr){
          setConnState('Sync paused')
          if(apiErr?.status===401||apiErr?.status===403){setBridgeToken('');setConnState('Session expired');setMessage('Windows sync stopped. Check your session.');return}
          if(apiErr?.status===429||apiErr?.status===503){
            wait=Math.min(60000,Math.max((apiErr.retryAfter||0)*1000,5000*(2**Math.min(backoff,4))))+Math.random()*500
            backoff=Math.min(backoff+1,5)
            await fetch(bridgeUrl+'/ack',{
              method:'POST',signal:control.signal,credentials:'omit',redirect:'error',cache:'no-store',
              headers:{'Content-Type':'application/json','X-Bridge-Token':bridgeToken},
              body:JSON.stringify({retry_status:apiErr.status,retry_after:apiErr.retryAfter||0,pending_ids:pendingIds}),
            }).catch(()=>{})
            setMessage('Server busy · retrying in '+Math.ceil(wait/1000)+'s')
          }else{
            setMessage(apiErr.message||'Upload interrupted')
          }
        }
      }catch(e){
        if(!control.signal.aborted){
          if(e instanceof TypeError){
            setConnState('Unreachable')
            setMessage('Local bridge unreachable on '+bridgeUrl+'. Check start-cloud-monitor.cmd and Chrome/Edge Local Network Access permissions.')
          }else{
            setMessage(e.message||'Bridge polling interrupted')
          }
        }
      }
      if(!control.signal.aborted)timer=setTimeout(poll,wait)
    }
    poll()
    return()=>{control.abort();clearTimeout(timer)}
  },[bridgeToken,connectedId,bridgeUrl])

  if(!visible)return null

  const primary=info.devices.find(d=>d.id===connectedId)||info.devices[0]||null
  const pending=bridgeStatus?.pending_count??primary?.pending_count??0
  const capacity=bridgeStatus?.queue_capacity??primary?.queue_capacity??0
  const util=capacity>0?Math.round((pending/capacity)*100)+'%':'—'
  const secLog=bridgeStatus?.security_log??primary?.security_log
  const dfdLog=bridgeStatus?.defender_log??primary?.defender_log
  const chStatus=bridgeStatus?.channel_status||primary?.channel_status||{}
  const covAvail=['security','defender','system','application'].filter(k=>['AVAILABLE','NO_MATCHING_EVENTS'].includes(chStatus[k])).length
  const covPct=Object.keys(chStatus).length?Math.round((covAvail/4)*100):0
  const collTs=bridgeStatus?.last_collection_ts??primary?.last_collection_ts
  const collectedCnt=bridgeStatus?.collected_events??primary?.collected_events??0
  const hb=bridgeStatus?.last_heartbeat_ts??primary?.last_seen_ts
  const syncTs=bridgeStatus?.last_sync_ts??primary?.last_sync_ts
  const paired=bridgeStatus?.paired??(primary?.status==='paired')
  const guidance=admin?(info.permission_guidance||[]):[]
  const chBadge=k=>{const v=chStatus[k]||(k==='security'&&secLog?'AVAILABLE':k==='defender'&&dfdLog?'AVAILABLE':'UNKNOWN');return v}

  const active=bridgeToken&&connState==='Connected'&&!offline
  const recent=data.stream.filter(e=>e.source==='console'&&!e.context?.synthetic).slice(0,4)
  return <section className="monitor">
    <div className="monitorRow">
      <div className="monitorIcon"><ShieldCheck/></div>
      <div><h2>App activity</h2>
        <p>Sign-ins, sign-outs and incident views are recorded automatically.</p>
        <small>{offline?'Waiting for the server':!online?'Detection worker unavailable':'Last updated '+time(data.clock)}</small>
      </div>
      <b className={online?'live':'down'}>{online?'Monitoring':offline?'Offline':'Delayed'}</b>
    </div>
    {recent.length>0&&<details><summary>Recent app activity</summary>
      {recent.map(e=><article className="line" key={e.id}><b>{readable(e.kind)}</b><span>{e.actor}</span><small>{time(e.ts)}</small></article>)}
    </details>}
    <div className="monitorRow windowsRow">
      <div className="monitorIcon"><Layers/></div>
      <div><h2>Windows activity</h2>
        <p>{active?'Windows logs and network activity sync while this tab is open.':admin?'Run start-cloud-monitor.cmd on this PC and allow local network access. It connects automatically at admin sign-in.':'An administrator can start the Windows agent to sync device activity.'}</p>
        {active&&<small>{covAvail} of 4 log channels available · {pending} pending {syncTs?' · Last sync '+time(syncTs):''}</small>}
        {!active&&primary?.last_sync_ts&&<small>Last device sync · {time(primary.last_sync_ts)}</small>}
      </div>
      <b className={active?'live':'mutedStatus'}>{active?'Connected':working?'Connecting…':bridgeToken?'Sync paused':'Not connected here'}</b>
    </div>
    {admin&&<div className="monitorActions">
      {bridgeToken?<button disabled={working} onClick={()=>disconnect(connectedId)}>Stop sync</button>:
        <button disabled={working||!port} onClick={()=>completePairing()}><RefreshCw/>Check connection</button>}
      {permStatus==='denied'&&<p className="down">Allow Local Network Access in the browser settings for this site.</p>}
      {message&&<small role="status">{message}</small>}
    </div>}
    <details className="deviceDetails"><summary>Windows settings and diagnostics</summary>
      <Measurement values={{device:primary?.id,connection:connState,log_coverage:covPct+'%',last_collection:collTs?time(collTs):null,
        last_heartbeat:hb?time(hb):null,last_sync:syncTs?time(syncTs):null,collected:collectedCnt,pending,retries:bridgeStatus?.retry_count??primary?.retry_count,
        failed:bridgeStatus?.failed_count??primary?.failed_count,queue_usage:util,security:chBadge('security'),defender:chBadge('defender'),
        system:chBadge('system'),application:chBadge('application'),browser_permission:permStatus,
        ...(role!=='viewer'?{'Receipt key fingerprint':bridgeStatus?.receipt_key_fingerprint||info.receipt_key_fingerprint}:{})}}/>
      {guidance.map((g,i)=><article key={i}><b>{g.channel} · {g.status}</b><p>{g.summary} {g.action}</p>{g.admin_command_example&&<small><code>{g.admin_command_example}</code></small>}</article>)}
      {admin&&<div className="manualActions">
        {!bridgeToken&&<button disabled={working||!port} onClick={startPairing}>Use an approval code</button>}
        {!bridgeToken&&paired&&<button disabled={working} onClick={()=>{setMode('reconnecting');setApprovalCode('');setPairingCode('')}}>Reconnect manually</button>}
        {!bridgeToken&&primary?.session_active&&<button disabled={working} onClick={()=>disconnect(primary.id)}>Stop device session</button>}
        {primary?.status==='paired'&&<button className="quiet" disabled={working} onClick={()=>unpair(primary.id)}>Remove device</button>}
        <button className="quiet" disabled={working} onClick={refreshBridgeStatus}>Refresh status</button>
      </div>}
    {admin&&mode==='pairing'&&<form onSubmit={completePairing} style={{marginTop:14}}>
      <p>Run <code>start-cloud-monitor.cmd</code> on this PC and copy the local approval code printed in that console window. Secrets are cleared from memory immediately after pairing.</p>
      <div className="line" style={{justifyContent:'flex-start',flexWrap:'wrap',marginTop:8}}>
        <input type="password" autoComplete="off" placeholder="Local approval code" value={approvalCode} onChange={e=>setApprovalCode(e.target.value)} required/>
        <button type="submit" disabled={working}>Confirm Pairing</button>
        <button type="button" className="quiet" onClick={()=>{setMode('idle');setPairingCode('');setApprovalCode('')}}>Cancel</button>
      </div>
    </form>}
    {admin&&mode==='reconnecting'&&<form onSubmit={completeReconnect} style={{marginTop:14}}>
      <div className="line" style={{justifyContent:'flex-start',flexWrap:'wrap',marginTop:8}}>
        <input type="password" autoComplete="off" placeholder="Local approval code" value={approvalCode} onChange={e=>setApprovalCode(e.target.value)} required/>
        <button type="submit" disabled={working}>Authorize Reconnect</button>
        <button type="button" className="quiet" onClick={()=>{setMode('idle');setApprovalCode('')}}>Cancel</button>
      </div>
    </form>}
    {role!=='viewer'&&<details style={{marginTop:14}}><summary>View Delivery History ({info.delivery_history.length})</summary>
      {info.delivery_history.length?<div className="scroll"><table><thead><tr>{['Time','Device','Accepted','Duplicates','Failed','Status'].map(k=><th key={k}>{k}</th>)}</tr></thead>
      <tbody>{info.delivery_history.map(h=><tr key={h.id}><td>{time(h.ts)}</td><td>{h.device_id}</td><td>{h.accepted_count}</td><td>{h.duplicate_count}</td><td>{h.failed_count}</td><td><span className={h.status==='accepted'?'benign':h.status==='partial'?'flagged':'malicious'}>{h.status}</span></td></tr>)}</tbody></table></div>:<p>No delivery receipts recorded yet.</p>}
    </details>}
    </details>
  </section>
}
function formatBytes(n){
  if(n==null||!Number.isFinite(n))return '—'
  if(n<1024)return Math.round(n)+' B'
  const u=['KB','MB','GB','TB']
  let v=n/1024,i=0
  while(v>=1024&&i<u.length-1){v/=1024;i++}
  return v.toFixed(1)+' '+u[i]
}
function StoragePanel({visible}){
  const [info,setInfo]=useState(null)
  const [loading,setLoading]=useState(false)
  const [err,setErr]=useState('')
  async function load(){
    setLoading(true);setErr('')
    try{
      const res=await api('admin/storage')
      if(res===null){setErr('Session expired. Sign in again.');return}
      setInfo(res)
    }catch(e){setErr(e.message||'Unable to load storage diagnostics')}finally{setLoading(false)}
  }
  useEffect(()=>{
    if(!visible)return
    load()
    const timer=setInterval(load,30000)
    return()=>clearInterval(timer)
  },[visible])
  if(!visible)return null
  if(loading&&!info)return <section><h2>Storage &amp; Backups</h2><p>Loading storage diagnostics…</p></section>
  if(err&&!info)return <section><div className="line"><h2>Storage &amp; Backups</h2><button type="button" className="quiet" onClick={load}><RefreshCw/>Retry</button></div><p className="down">{err}</p></section>
  if(!info)return <section><h2>Storage &amp; Backups</h2><p>Storage diagnostics are currently unavailable.</p></section>
  const db=info.database||{}
  const bk=info.backup||{}
  const rt=info.retention||{}
  const pol=rt.policy||{}
  const elig=rt.eligible_counts||{}
  const prot=rt.protected_counts||{}
  const warns=info.warnings||[]
  const statusMap={healthy:'Healthy',degraded:'Degraded',no_backups:'No backups',unverified:'Unverified',unconfigured:'Not configured',disabled:'Disabled',unavailable:'Unavailable',misconfigured:'Misconfigured',external_managed:'External / Managed'}
  return <>
    <section>
      <div className="line"><h2>Database &amp; backup status</h2><button type="button" className="quiet" disabled={loading} onClick={load}><RefreshCw/>{loading?'Refreshing…':'Refresh'}</button></div>
      <div className="health">
        <small className={db.health_ok?'live':'down'}>{db.health_ok?'Database healthy':'Schema attention needed'}</small>
        <small>{db.dialect==='postgresql'?'PostgreSQL':db.dialect==='sqlite'?'SQLite':'Database'}</small>
        <small>{statusMap[bk.status]||bk.status||'Unavailable'}</small>
      </div>
      <div className="metrics">
        <div><small>Database size</small><strong>{db.size_display||formatBytes(db.size_bytes)}</strong></div>
        <div><small>Schema revision</small><strong>{db.revision||'—'}</strong></div>
        <div><small>Verified backups</small><strong>{bk.verified_count??0} / {bk.total_count??0}</strong></div>
        <div><small>Backup storage used</small><strong>{formatBytes(bk.total_size_bytes)}</strong></div>
        <div><small>Available storage</small><strong>{bk.free_space_mb!=null?Math.round(bk.free_space_mb)+' MiB':'—'}</strong></div>
        <div><small>Encryption</small><strong>{bk.encryption_configured?'Configured':bk.last_success_encrypted?'Active (executor)':bk.encryption_required?'Missing (required)':'Optional / Off'}</strong></div>
        <div><small>Automated schedule</small><strong>{bk.enabled?(bk.scheduler_active?'Active':'Enabled (idle)'):'Disabled'}</strong></div>
        <div><small>Verification status</small><strong>{bk.last_success_verified?'Verified':bk.total_count?'Pending':'No backup'}</strong></div>
      </div>
      <div className="line" style={{flexWrap:'wrap',justifyContent:'flex-start',gap:'18px'}}>
        <small>Last successful backup: {bk.last_success_ts?time(bk.last_success_ts)+(bk.last_success_id?' · '+bk.last_success_id:''):'None recorded'}</small>
        <small>Last failed backup: {bk.last_failure_ts?time(bk.last_failure_ts)+(bk.last_failure_code?' · '+bk.last_failure_code:''):'None'}</small>
        <small>Next scheduled backup: {bk.next_scheduled_ts?time(bk.next_scheduled_ts):'Not scheduled'}</small>
      </div>
      {err&&<p className="down">{err}</p>}
      {warns.length>0&&<div style={{marginTop:14}}><h3>Maintenance warnings</h3>{warns.map((w,i)=><p key={i} className="down">{w}</p>)}</div>}
    </section>
    <section>
      <div className="line"><h2>Data retention policy</h2><small>{rt.dry_run_only?'Dry-run preview only':'Apply mode enabled'}</small></div>
      {rt.unavailable?<p>Retention dry-run preview is currently unavailable.</p>:<>
        <p>{(rt.total_eligible??0).toLocaleString()} record(s) eligible for cleanup under current policy · {(prot.preserved_incidents??0).toLocaleString()} incident(s) preserved · {(prot.training_labels??0).toLocaleString()} training label(s) protected · {(prot.pending_jobs??0)} pending / {(prot.failed_jobs??0)} failed job(s) preserved</p>
        <div className="scroll"><table><thead><tr>{['Category','Policy','Eligible (dry-run)','Preservation rule'].map(k=><th key={k}>{k}</th>)}</tr></thead><tbody>
          <tr><td>Raw / processed events</td><td>{pol.raw_events_days??'—'} days</td><td>{elig.events??0}</td><td>Keeps open/flagged/inconclusive/labeled evidence &amp; job refs</td></tr>
          <tr><td>Closed incidents</td><td>{pol.closed_incidents_days??'—'} days</td><td>{elig.incidents??0}</td><td>Keeps open, flagged, inconclusive, labeled &amp; held cases</td></tr>
          <tr><td>Audit logs</td><td>{pol.audit_days??'—'} days</td><td>{elig.audit??0}</td><td>Keeps audit entries linked to preserved cases</td></tr>
          <tr><td>Delivery receipts</td><td>{pol.delivery_receipts_days??'—'} days</td><td>{elig.delivery_receipts??0}</td><td>Preserves device relationships</td></tr>
          <tr><td>Expired sessions</td><td>{pol.cleanup_expired_tokens?'Enabled':'Disabled'}</td><td>{elig.tokens??0}</td><td>Active sessions preserved</td></tr>
          <tr><td>Expired pairings</td><td>{pol.expired_pairing_days??'—'} days</td><td>{elig.device_pairings??0}</td><td>Used/active pairings preserved</td></tr>
          <tr><td>Stale heartbeats</td><td>{pol.stale_heartbeat_hours??'—'} h</td><td>{elig.worker_health??0}</td><td>Online worker rows preserved</td></tr>
          <tr><td>Backup history</td><td>{bk.retention_days??'—'} days / max {bk.max_count??'—'}</td><td>CLI only</td><td>Last known good verified backup never deleted</td></tr>
        </tbody></table></div>
        <small style={{marginTop:10}}>Defaults are demonstration policies, not legal compliance guarantees. Destructive cleanup and restoration run exclusively via the CLI with a verified recent backup.</small>
      </>}
    </section>
  </>
}
function Monitoring({data}){
  const host=data.sensors.find(e=>e.kind==='snapshot')
  const flow=data.sensors.find(e=>e.kind==='flow')
  const live=host && data.clock-host.ts<55
  const ctx=host?.context
  const net=flow?.context
  const features=data.sensors.find(e=>e.kind==='flow' && e.features)?.features||{}
  const samples=features.baseline_samples??0
  return host||net?<details className="sensorHistory"><summary>Windows collector · Latest samples and network history</summary><section><h2>Windows collector</h2>
    <p className={live?'live':'down'}>{live?'Recent Windows sample':host?'No recent sample':'Waiting for first sample'} {host&&' · '+time(host.ts)}</p>
    {host&&<p>Device {ctx.device} · Security log {ctx.security_log?'connected':'unavailable'} · Defender log {ctx.defender_log?'connected':'unavailable'}</p>}
    {net&&<div className="metrics">{[['Processes',ctx?.processes],['New processes',ctx?.started],['TCP connections',net.connections],['Destinations',net.destinations],['Remote ports',net.ports],['Sent (KB)',Math.round(net.sent/1024)],['Received (KB)',Math.round(net.received/1024)]].map(([k,v])=><div key={k}><small>{k}</small><strong>{v}</strong></div>)}</div>}
    {net&&<small>Transfer across all interfaces in {net.duration}s. TCP counts are snapshots.</small>}
    {net&&<p>{samples<20?'Learning baseline · '+samples+' of 20 samples':'Device baseline active · '+samples+' prior samples'} · Rolling hour</p>}
    {live&&<p>Isolation Forest · {features.device_anomaly!=null?'Score '+features.device_anomaly+' / cutoff '+Math.max(.5,features.device_limit):'Learning from local traffic ('+samples+'/40)'}</p>}
    {net?.top_processes?.length>0&&<><p>{net.new_connections} new TCP connections · {net.short_lived} short observed lifetimes · {net.owners} owners</p>
    <div className="metrics">{net.top_processes.map((v,i)=><div key={i}><small>{v.process}</small><strong>{v.connections}</strong></div>)}</div></>}
  </section><section><h2>Network history</h2>
  <div className="scroll"><table><thead><tr>{['Time','TCP','Destinations','Ports','Bytes sent','Bytes received'].map(k=><th key={k}>{k}</th>)}</tr></thead>
  <tbody>{data.sensors.filter(e=>e.kind==='flow').map(e=><tr key={e.ts}><td>{time(e.ts)}</td>{['connections','destinations','ports','sent','received'].map(k=><td key={k}>{e.context[k]?.toLocaleString()??'—'}</td>)}</tr>)}</tbody></table></div></section></details>:null
}

function Sessions({data}){
  const [key,choose]=useState(''),[items,show]=useState([])
  useEffect(()=>{
    if(!key)return
    let ok=true
    api('session?key='+encodeURIComponent(key)).then(a=>{if(ok)show(a||[])}).catch(()=>{if(ok)show(null)})
    return ()=>{ok=false}
  },[key,data.sessions.find(i=>i.session===key)?.count])
  return <section><h2>Recent sessions</h2>{data.sessions.map(s=><div key={s.session}>
    <button className="sessionRow" aria-expanded={key===s.session} onClick={()=>{show([]);choose(key===s.session?'':s.session)}}>
      <ChevronRight/>{s.session}<small>{time(s.end)} · {s.count} events · Peak risk {s.risk}</small>
    </button>{key===s.session&&(items?items.map(e=><article key={e.id}><small>{time(e.ts)} · {e.context?.layer||e.source} · {e.ip}</small><b>{e.kind.replaceAll('_',' ')} · {e.target}</b>{e.context?.method} {e.context?.status||''} {e.context?.destination} {e.context?.request_id&&' · Request '+e.context.request_id.slice(0,10)} {e.context?.process_id>0&&' · PID '+e.context.process_id} · Risk {e.score}</article>):'Unable to load session')}
  </div>)}</section>
}
function Benchmark(){
  const [result,set]=useState()
  useEffect(()=>{api('benchmark').then(set).catch(()=>set({}))},[])
  if(!result?.test)return null
  return <section><h2>UNSW-NB15 · Offline flow evaluation</h2>
  <p>{result.test.toLocaleString()} test flows · Excluded family {result.excluded} ({result.unseen_count} flows)</p>
  <div className="metrics">{['precision','recall','f1','average_precision','false_positive_rate','unseen_recall'].map(k=><div key={k}><small>{k.replaceAll('_',' ')}</small><strong>{(100*result[k]).toFixed(1)}%</strong></div>)}</div>
  <small>Flow model {result.installed?'installed':'unavailable'} · Windows uses its own local model. These scores apply to benchmark flows only.</small>
  {result.selected&&<><p>{result.selected.length} selected features · {result.independent_anomalies} alerts from Isolation Forest alone · Brier score {result.brier.toFixed(3)}</p>
  <details><summary>Rare classes · below 1% of training rows</summary>{Object.entries(result.rare).map(([label,v])=><p key={label}>{label} · {v.alerts} alerts / {v.test} cases · {v.correct_alerts} correctly named alerts</p>)}</details>
  <p>Selected fields · {result.selected.join(', ')}</p></>}
  <details><summary>Feature importance and classification</summary>
  {Object.entries(result.importance).sort((a,b)=>b[1]-a[1]).map(([k,v])=><p key={k}>{k} · {v.toFixed(4)} change in macro F1</p>)}
  {Object.entries(result.known).filter(([,v])=>v.support).map(([k,v])=><p key={k}>{k} · F1 {v['f1-score'].toFixed(3)} · {v.support} samples</p>)}</details>
  </section>
}
function Alerts({data}){
  const last=React.useRef(null)
  const [enabled,set]=useState(false),[msg,notify]=useState('')
  useEffect(()=>{
    const current=new Map(data.incidents.map(i=>[i.id,i.score]))
    const fresh=data.incidents.filter(i=>i.status==='open'&&last.current&&(!last.current.has(i.id)||i.score>last.current.get(i.id)))
    last.current=current
    if(fresh.length){
      const summary=fresh.length===1?fresh[0].title+' · Risk '+fresh[0].score:fresh.length+' new or escalated incidents'
      notify(summary)
      if(enabled&&Notification.permission==='granted')try{new Notification('Sentinel',{body:summary,tag:fresh[0].id})}catch{set(false)}
    }
  },[data,enabled])
  return <>{msg&&<button className="notice" onClick={()=>notify('')}>{msg}<X/></button>}
  {'Notification' in window&&<button className="quiet" onClick={async()=>{
    if(enabled)return set(false)
    if(await Notification.requestPermission()==='granted')set(true)
    else notify('Notifications blocked by browser')
  }}>{enabled?'Mute desktop alerts':'Enable desktop alerts'}</button>}</>
}
function App(){
  const [hours,range]=useState(6),[period,limit]=useState(null),[offline,lost]=useState(false),[sort,order]=useState(false),[notice,say]=useState('')
  const ticket=React.useRef(0)
  function go(name,s='all',p=null){tab(name);filter(s);search('');limit(p);open(null);if(s!=='all')requestAnimationFrame(()=>document.getElementById('results')?.scrollIntoView({block:'start'}))}
  useEffect(()=>{const key=e=>{if(e.key==='Escape')open(null)};window.addEventListener('keydown',key);return()=>window.removeEventListener('keydown',key)},[])
  useEffect(()=>{const timer=setTimeout(()=>say(''),3500);return()=>clearTimeout(timer)},[notice])
  const [data,set]=useState(),[page,tab]=useState('Incidents'),[query,search]=useState(''),[status,filter]=useState('all'),[evCategory,setEvCategory]=useState('all'),[id,open]=useState(),[error,warn]=useState(''),[busy,wait]=useState(false)
  const retryDelay=React.useRef(2500)
  const pollAttempt=React.useRef(0)
  async function refresh(){
    const seq=++ticket.current
    try{
      const result=await api('dashboard?hours='+hours)
      if(seq===ticket.current){
        retryDelay.current=2500;pollAttempt.current=0
        set(result);lost(false);if(!result)go('Incidents')
      }
    }
    catch(e){
      if(seq===ticket.current){
        if(e?.status===429||e?.status===503){
          const waitMs=Math.min(60000,Math.max((e.retryAfter||0)*1000,2500*(2**Math.min(pollAttempt.current,4))))+Math.random()*500
          pollAttempt.current=Math.min(pollAttempt.current+1,5)
          retryDelay.current=waitMs
          warn(e.message)
        }else{
          lost(true)
        }
      }
    }
  }
  async function run(path,body={},done){
    if(busy)return
    wait(true);warn('')
    try{await api(path,body);done?.();say(path==='replay'?'Demo events queued':path.startsWith('incidents/')?'Review saved':'');await refresh()}catch(e){warn(e.message)}finally{wait(false)}
  }
  const isSignedOut=data===null
  useEffect(()=>{
    if(isSignedOut)return
    let active=true,timer
    const loop=async()=>{
      await refresh()
      if(active)timer=setTimeout(loop,retryDelay.current)
    }
    loop()
    return()=>{active=false;clearTimeout(timer)}
  },[hours,isSignedOut])
  const alert=error?<button className="error" onClick={()=>warn('')}>{error}<X/></button>:offline?<button className="error" onClick={refresh}>Connection lost · Retry</button>:notice?<div className="notice">{notice}</div>:null
  if(!data)return <>{alert}{data===null?<Login run={run} busy={busy}/>:<main>Connecting…</main>}</>
  const {incidents,role,models}=data
  const flagged=incidents.filter(i=>i.status==='flagged')
  const row=incidents.find(i=>i.id===id)
  const admin=role==='admin'
  const visible=(page==='Review queue'?flagged:incidents).filter(i=>(status==='all'||i.status===status||({High:i.score>=90,Elevated:i.score>=75&&i.score<90,Moderate:i.score<75})[status])&&[i.title,i.actor,i.source,i.id,...Object.keys(i.evidence.signals)].join(' ').toLowerCase().includes(query.toLowerCase()))
  if(sort)visible.sort((a,b)=>b.score-a.score)
  const online=!offline&&data.worker&&data.clock-data.worker<16
  const menu=[['Incidents',Radio],['Events',Activity],['Monitoring',Layers],['Sessions',ShieldCheck],['Review queue',Inbox],['Models',Boxes],...(role==='viewer'?[]:[['Audit',ScrollText]]),...(admin?[['Storage',HardDrive]]:[])]
  return <>{alert}<header><Brand/><nav>{menu.map(([name,Icon])=><button key={name} aria-current={page===name?"page":undefined} className={page===name?'selected':''} onClick={()=>{go(name)}}><Icon/>{name}</button>)}</nav>
    <button className="quiet" title="Sign out" onClick={()=>run('logout',{},()=>{tab('Incidents');open(null)})}>{role}<LogOut/></button></header>
    <main aria-busy={busy}><div className="line"><div><h1>{page==='Incidents'?'Security overview':page}</h1><div className="health"><small className={online?"live":"down"}>{offline?"Disconnected":online?"Worker online":"No heartbeat"}</small><small>{data.database?(data.database==='postgresql'?'PostgreSQL':'SQLite'):'Protected DB'}</small><small>{data.pending} pending · {data.failed} failed</small></div></div>
    <Alerts data={data}/>{admin&&data.demo&&page==='Incidents'&&<button onClick={()=>run('replay')}><RefreshCw/>Replay demo</button>}
    {admin&&page==='Models'&&<button onClick={()=>run('train')}>Train candidate</button>}</div>
    <WindowsBridge key={role} role={role} data={data} online={online} offline={offline} visible={page==='Monitoring'}/>
    <StoragePanel visible={page==='Storage'&&admin}/>
    {page==='Storage'?null:page==='Monitoring'?<Monitoring data={data}/>:page==='Sessions'?<Sessions data={data}/>:page==='Events'?<section><div className="line"><h2>Recent events</h2><div className="line" style={{gap:8,flexWrap:'wrap'}}><select aria-label="Event category" value={evCategory} onChange={e=>setEvCategory(e.target.value)}>{['all','authentication','privilege','account','audit','defender','process','system','application','network','host'].map(c=><option key={c} value={c}>{c==='all'?'All categories':c}</option>)}</select><input placeholder="Filter events" value={query} onChange={e=>search(e.target.value)}/></div></div>{period&&<button onClick={()=>limit(null)}>{time(period[0])} – {time(period[1])} <X/></button>}<p>Showing matches from the latest 100 events</p>{data.stream.filter(e=>(!period||e.ts>=period[0]&&e.ts<=period[1])&&(evCategory==='all'||e.context?.event_category===evCategory||e.context?.layer===evCategory)&&Object.values(e).join(' ').toLowerCase().includes(query.toLowerCase())).map(e=><article key={e.id}><div className="line"><b>{e.actor} · {e.kind.replaceAll('_',' ')} {e.context?.synthetic&&<span className="flagged">Synthetic</span>}</b><small>{time(e.ts)}</small></div>{e.source} · {e.context?.event_category||e.context?.layer}{e.context?.event_id>0?' · ID '+e.context.event_id:''} · {e.ip} · {e.target} · Risk {e.score??'pending'}</article>)}</section>:page==='Audit'?<section><History list={data.audit}/></section>:page==='Models'?<>
      <Benchmark/><p>{data.labels} confirmed labels · The newest 25% are held out for anomaly evaluation. Review false positives and misses before approval.</p>
      {models.map(m=><section key={m.id}><div className="line"><h2>{m.id.slice(0,8)} · {m.state}</h2>{admin&&m.state!=='active'&&<button onClick={()=>run('models/'+m.id+'/'+(m.state==='candidate'?'approve':'rollback'))}>{m.state==='candidate'?'Approve & activate':'Roll back'}</button>}</div>
      <small>{time(m.ts)}</small><p>{Object.entries(m.metrics).map(([k,v])=>k.replaceAll('_',' ')+': '+v).join(' · ')}</p></section>)}</>:<>
      {page==='Incidents'&&<><div className="stats">{[[Activity,'Events received',data.events],[Layers,'Open incidents',incidents.filter(i=>i.status==='open').length],[TriangleAlert,'High risk (90+)',incidents.filter(i=>i.score>=90).length],[Flag,'Needs review',flagged.length]].map(([Icon,label,n],i)=><button onClick={()=>go(["Events","Incidents","Incidents","Review queue"][i],["all","open","High","all"][i])} key={label}><Icon/>{label}<strong>{n.toLocaleString()}</strong></button>)}</div><Pulse {...{data,hours,range,go}}/></>}
      <section className="list cases" id="results"><div className="line"><h2>{page==='Incidents'?'Incidents':'Flagged incidents'}</h2><label className="search"><Search/><input type="search" aria-label="Search incidents" placeholder="Search incidents" value={query} onChange={e=>search(e.target.value)}/></label>
      {page==='Incidents'&&<select aria-label="Status" value={status} onChange={e=>filter(e.target.value)}>{['all','High','Elevated','Moderate','open','flagged','malicious','benign','inconclusive'].map(s=><option key={s} value={s}>{s==='all'?'All incidents':s}</option>)}</select>}</div>
      <div className="scroll"><table><thead><tr>{['Risk','What happened','User or device','Status','Event time',''].map(k=><th key={k}>{k==='Risk'?<button className="quiet" onClick={()=>order(!sort)}>Risk {sort?'↓':'↕'}</button>:k}</th>)}</tr></thead><tbody>
      {visible.map(i=><tr key={i.id} onClick={()=>open(i.id)}><td><b className={"risk "+severity(i.score)}>{i.score}</b><small>{severity(i.score)}</small></td><td><button className="quiet">{i.title} {i.evidence?.synthetic&&<span className="testTag">Test</span>}</button><small>{readable(i.source)} &middot; #{i.id.slice(0,8)}</small></td><td>{i.actor}</td><td><span className={i.status}>{i.status}</span></td><td>{time(i.ts)}</td><td><ChevronRight/></td></tr>)}</tbody></table></div>
      <p>{visible.length?visible.length+' of '+incidents.length+' recent incidents':'No matching incidents'}</p></section></>}
    </main>{row&&<Drawer key={row.id} row={row} close={()=>open(null)} role={role} run={run}/>}</>
}
createRoot(document.getElementById('root')).render(<App/>)

