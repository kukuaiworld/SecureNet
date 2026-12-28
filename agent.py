"""Local-only Windows collector. No packet payloads, command lines or credentials."""
import hashlib
import sys
import json
import os
import random
import sqlite3
import subprocess
import time
import uuid
from pathlib import Path
import httpx
import psutil
from collections import Counter

ROOT = Path(__file__).resolve().parent
bridge = "--bridge" in sys.argv
if not bridge:
    env = dict(line.strip().split("=",1) for line in (ROOT/".env").read_text(encoding="utf-8").splitlines()
               if "=" in line and not line.strip().startswith("#"))
device = hashlib.sha256(os.environ["COMPUTERNAME"].encode()).hexdigest()[:12]
store = sqlite3.connect(":memory:" if bridge else ROOT/"agent.db")
store.execute("create table if not exists queue(id text primary key, payload text)")
store.execute("create table if not exists checkpoints(channel text primary key, record integer)")
if not bridge:
    client = httpx.Client(base_url=os.getenv("SENTINEL_URL","http://127.0.0.1:8080").rstrip("/"),
                          headers={"X-Source-Key":env["SOURCE_KEY"]},trust_env=False,timeout=4)

def emit(kind, layer, title, external=None, stamp=None, **fields):
    body = dict(kind=kind, actor="host."+device, ip="127.0.0.1", target=title,
                ts=stamp or time.time(), external=external or uuid.uuid4().hex,
                context=dict(device=device, client="sentinel-windows", layer=layer, **fields))
    store.execute("insert or ignore into queue values (?,?)",(body["external"],json.dumps(body)))

def logs(channel, codes):
    last = store.execute("select record from checkpoints where channel=?",(channel,)).fetchone()
    script = """
    $ErrorActionPreference='Stop'
    $channel='CHANNEL'
    $end=(Get-WinEvent -LogName $channel -MaxEvents 1).RecordId
    $start=STARTID
    if ($start -gt $end) { $start=0 }
    $query='*[System[(CODES) and EventRecordID > '+$start+' and EventRecordID <= '+$end+']]'
    $items=@()
    try {
      $items=@(Get-WinEvent -LogName $channel -FilterXPath $query -Oldest -MaxEvents 100 |
        ForEach-Object { @{id=$_.Id; record=$_.RecordId; stamp=([DateTimeOffset]$_.TimeCreated).ToUnixTimeMilliseconds()} })
    } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
    if ($items.Count -eq 100) { $end=$items[-1].record }
    @{items=$items; high=$end} | ConvertTo-Json -Compress -Depth 4
    """.replace("CHANNEL",channel).replace("STARTID",str(last[0]) if last else "$end").replace("CODES"," or ".join("EventID="+str(n) for n in codes))
    try:
        result=json.loads(subprocess.check_output(["powershell.exe","-NoProfile","-NonInteractive","-Command",script],
            stderr=subprocess.DEVNULL,timeout=10,creationflags=subprocess.CREATE_NO_WINDOW))
    except (subprocess.SubprocessError,ValueError):
        return False
    for row in result["items"]:
        emit(codes[row["id"]],"host","Windows event "+str(row["id"]),
             f'{device}-{row["id"]}-{row["record"]}-{row["stamp"]}',row["stamp"]/1000)
    store.execute("insert or replace into checkpoints values (?,?)",(channel,result["high"]))
    return True

_backoff_step = 0

def _retry_delay(response):
    global _backoff_step
    raw = response.headers.get("Retry-After", "")
    try:
        header_wait = float(raw)
    except ValueError:
        header_wait = 0.0
    wait = min(60.0, max(header_wait, float(2 ** min(_backoff_step, 5)))) + random.uniform(0.0, 1.0)
    _backoff_step = min(_backoff_step + 1, 6)
    return wait

def flush():
    global _backoff_step
    if bridge:
        store.execute("delete from queue where rowid not in (select rowid from queue order by rowid desc limit 500)")
        store.commit()
        return 0.0
    for key,payload in store.execute("select id,payload from queue order by rowid limit 200").fetchall():
        response=client.post("/api/events",json=json.loads(payload))
        if response.status_code in (429, 503):
            delay = _retry_delay(response)
            print("Rate limited or busy; retrying in", round(delay, 1), "s", flush=True)
            return delay
        response.raise_for_status()
        _backoff_step = 0
        store.execute("delete from queue where id=?",(key,))
        store.commit()
    return 0.0

def serve():
    from http.server import BaseHTTPRequestHandler, HTTPServer
    origin="https://secure-net-blond.vercel.app"
    class Handler(BaseHTTPRequestHandler):
        def respond(self, preflight=False):
            if (self.headers.get("Host")!="127.0.0.1:18761" or self.headers.get("Origin")!=origin
                    or self.path!="/samples"):
                return self.send_error(403)
            body=b""
            if not preflight:
                if self.headers.get("X-Sentinel")!="1":
                    return self.send_error(403)
                for key in self.headers.get("X-Ack","").split(",")[:20]:
                    store.execute("delete from queue where id=?",(key,))
                store.commit()
                body=json.dumps([json.loads(row[0]) for row in store.execute(
                    "select payload from queue order by rowid limit 20")]).encode()
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin",origin)
            self.send_header("Access-Control-Allow-Headers","X-Sentinel, X-Ack")
            self.send_header("Access-Control-Allow-Methods","GET")
            self.send_header("Access-Control-Allow-Private-Network","true")
            self.send_header("Cache-Control","no-store")
            self.send_header("Content-Type","application/json")
            self.end_headers()
            self.wfile.write(body)
        def do_OPTIONS(self):
            self.respond(True)
        def do_GET(self):
            self.respond()
    server=HTTPServer(("127.0.0.1",18761),Handler)
    server.timeout=1
    return server

def main():
    import msvcrt
    server=serve() if bridge else None
    guard=open(ROOT/("agent-bridge.lock" if bridge else "agent.lock"),"a+b")
    msvcrt.locking(guard.fileno(),msvcrt.LK_NBLCK,1)
    old=set(psutil.pids())
    net=psutil.net_io_counters()
    previous=time.monotonic()
    sockets={}
    while True:
        try:
            security=logs("Security",{4625:"login_failed",4728:"privilege_change",4732:"privilege_change"})
            defender=logs("Microsoft-Windows-Windows Defender/Operational",{1116:"defender_alert"})
            pids=set(psutil.pids())
            current=psutil.net_io_counters()
            live=[c for c in psutil.net_connections("tcp") if c.raddr and c.status=="ESTABLISHED"]
            peers=[c.raddr for c in live]
            tick=time.monotonic()
            current_sockets={(c.pid,c.laddr,c.raddr):sockets.get((c.pid,c.laddr,c.raddr),tick) for c in live}
            born=len(current_sockets.keys()-sockets.keys()) if sockets else 0
            brief=sum(tick-sockets[k]<45 for k in sockets.keys()-current_sockets.keys())
            owners=Counter(c.pid for c in live if c.pid)
            top=[]
            for pid,count in owners.most_common(5):
                try:
                    name=psutil.Process(pid).name()[:64]
                except psutil.Error:
                    name="Unavailable"
                top.append(dict(process=name,connections=count))
            sockets=current_sockets
            emit("snapshot","host","Windows processes",processes=len(pids),started=len(pids-old),
                 security_log=security,defender_log=defender)
            emit("flow","network","Established TCP connections",protocol="TCP",duration=round(tick-previous,2),
                 new_connections=born,short_lived=brief,owners=len(owners),top_processes=top,
                 connections=len(peers),destinations=len({r.ip for r in peers}),ports=len({r.port for r in peers}),
                 sent=max(0,current.bytes_sent-net.bytes_sent),received=max(0,current.bytes_recv-net.bytes_recv))
            old,net,previous=pids,current,tick
            store.commit()
            retry_wait=flush()
            if retry_wait:
                time.sleep(max(0.0, retry_wait - 15.0))
            else:
                print("Sample queued" if bridge else "Sample delivered",len(peers),"TCP connections",security,defender,flush=True)
        except (OSError,httpx.HTTPError,sqlite3.Error) as exc:
            print(type(exc).__name__,flush=True)
        if bridge:
            until=time.monotonic()+15
            while time.monotonic()<until:
                server.handle_request()
        else:
            time.sleep(15)

if __name__=="__main__":
    main()
