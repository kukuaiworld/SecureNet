import {JSDOM} from 'jsdom'
import {readFileSync} from 'node:fs'
import {setTimeout as delay} from 'node:timers/promises'
import assert from 'node:assert/strict'

const rawUrl = process.env.SENTINEL_URL || 'http://127.0.0.1:8080/'
const parsedUrl = new URL(rawUrl)
if (!['http:', 'https:'].includes(parsedUrl.protocol)) throw Error('Invalid SENTINEL_URL protocol')
const url = parsedUrl.href.endsWith('/') ? parsedUrl.href : parsedUrl.href + '/'
const expectedVersion = JSON.parse(readFileSync('package.json','utf8')).version
const indexHtml = readFileSync('dist/index.html','utf8')
const {window:w}=new JSDOM(indexHtml,{url,runScripts:'outside-only'})
const metaVersion = w.document.querySelector('meta[name="sentinel-version"]')?.getAttribute('content')
assert.equal(metaVersion, expectedVersion, 'dist/index.html version mismatch')
const get=selector=>w.document.querySelector(selector)
async function until(check){
  for(let i=0;i<100;i++){
    if(check())return
    await delay(50)
  }
  throw Error('Timeout waiting for '+check)
}
const jar=new Map()
let lastCsrf=''
function cookieHeader(){return Array.from(jar.entries()).map(([k,v])=>k+'='+v).join('; ')}
function saveCookies(headers){
  const list=typeof headers.getSetCookie==='function'?headers.getSetCookie():(headers.has('set-cookie')?[headers.get('set-cookie')]:[])
  for(const raw of list){
    const pair=raw.split(';')[0]
    const idx=pair.indexOf('=')
    if(idx<0)continue
    const name=pair.slice(0,idx).trim(),val=pair.slice(idx+1).trim()
    if(!val||/max-age=0/i.test(raw))jar.delete(name)
    else jar.set(name,val)
  }
}
const notifications=[]
w.Notification=class {
  static permission='granted'
  static async requestPermission(){return this.permission}
  constructor(title,options){notifications.push(options)}
}
let testAlert=false
w.requestAnimationFrame=fn=>w.setTimeout(fn,0)
w.Element.prototype.scrollIntoView=()=>{}
w.fetch=async(path,options={})=>{
  const cookie=cookieHeader()
  const response=await fetch(new URL(path,url),{...options,redirect:'error',
    headers:{...options.headers,...(cookie?{cookie}:{})}})
  saveCookies(response.headers)
  if(path==='/api/csrf'||path==='/api/login'||path.startsWith('/api/dashboard')){
    if(response.ok){
      const data=await response.json()
      if(data.csrf)lastCsrf=data.csrf
      if(testAlert&&path.startsWith('/api/dashboard')){
        data.incidents.unshift({...data.incidents[0],id:'ui-fixture',status:'open',title:'Notification test',score:92})
      }
      return new Response(JSON.stringify(data),{status:response.status,headers:response.headers})
    }
  }
  return response
}
try{
  w.eval(readFileSync('dist/app.js','utf8'))
  await until(()=>get('input[type=password]'))
  const envFile = process.env.SENTINEL_ENV_FILE || '.env'
  get('input[type=password]').value=readFileSync(envFile,'utf8').match(/^VIEWER_PASSWORD=(.+)$/m)[1].trim()
  get('.password button').click()
  await until(()=>get('#password').type==='text')
  get('.password button').click()
  await until(()=>get('#password').type==='password')
  get('form button[type=submit]').click()
  await until(()=>get('.bars button'))
  assert.match(get('.live').textContent,/Worker online/)
  get('.switch button').click()
  await until(()=>get('.charts small').textContent.includes('last 1h'))
  get('.bars button:last-child').click()
  await until(()=>get('h1').textContent==='Events')
  get('nav button').click()
  await until(()=>get('.split button'))
  get('.split button').click()
  await until(()=>get('select').value==='High')
  assert.ok(get('tbody tr'))
  for(const risk of w.document.querySelectorAll('.risk'))assert.ok(Number(risk.textContent)>=90)
  const search=get('.search input')
  const setQuery=Object.getOwnPropertyDescriptor(w.HTMLInputElement.prototype,'value').set
  for(const query of ['no-match@invalid.invalid','']){
    setQuery.call(search,query)
    search.dispatchEvent(new w.Event('input',{bubbles:true}))
    await until(()=>Boolean(get('tbody tr'))===!query)
  }
  get('tbody button').click()
  await until(()=>get('aside article'))
  get('aside .right').click()
  const page=name=>Array.from(w.document.querySelectorAll('nav button')).find(b=>b.textContent===name).click()
  page('Monitoring')
  await until(()=>get('h1').textContent==='Monitoring')
  assert.match(w.document.body.textContent,/Windows collector/)
  page('Sessions')
  await until(()=>get('.sessionRow'))
  get('.sessionRow').click()
  await until(()=>get('article'))
  page('Models')
  await until(()=>get('details'))
  assert.match(w.document.body.textContent,/UNSW-NB15/)
  Array.from(w.document.querySelectorAll('button')).find(b=>b.textContent==='Enable desktop alerts').click()
  await until(()=>w.document.body.textContent.includes('Mute desktop alerts'))
  testAlert=true
  await until(()=>notifications.some(n=>n.tag==='ui-fixture'))
  assert.match(get('.notice').textContent,/Notification test/)
  testAlert=false
  get('header > button').click()
  await until(()=>get('input[type=password]'))
  console.log('Passed login, activity, risk, evidence, monitoring, sessions, benchmark, simulated notification and logout')
}finally{
  if(jar.has('sid')&&lastCsrf)await w.fetch('/api/logout',{method:'POST',headers:{'X-CSRF-Token':lastCsrf}})
  w.close()
}
