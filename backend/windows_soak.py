"""Local Windows device-model soak. Only aggregate counters leave memory."""
import argparse
import json
import os
import time
from pathlib import Path

def run(seconds, interval):
    import psutil
    os.environ.update(DATABASE_URL='sqlite://', SECURENET_HOSTED='0', VERCEL='0')
    from detector import device_model
    past, previous = [], {}
    io = psutil.net_io_counters()
    start = time.monotonic()
    stats = dict(samples=0, scored=0, anomalies=0, errors=0, max_connections=0, max_gap=0)
    last = start
    while True:
        now = time.monotonic()
        try:
            live = [s for s in psutil.net_connections('tcp') if s.raddr and s.status == 'ESTABLISHED']
            sockets = {(s.pid,s.laddr,s.raddr):previous.get((s.pid,s.laddr,s.raddr),now) for s in live}
            new = psutil.net_io_counters()
            sample = dict(connections=len(live), ports=len({s.raddr.port for s in live}),
                destinations=len({s.raddr.ip for s in live}), owners=len({s.pid for s in live if s.pid}),
                sent=max(0,new.bytes_sent-io.bytes_sent),received=max(0,new.bytes_recv-io.bytes_recv),
                new_connections=len(sockets.keys()-previous.keys()),
                short_lived=sum(now-previous[k]<45 for k in previous.keys()-sockets.keys()))
            if len(past)>=40:
                value, limit, _ = device_model(past,sample)
                stats['scored']+=1
                stats['anomalies']+=int(value>limit)
            if previous or stats['samples']:
                past=(past+[sample])[-160:]
            previous,io=sockets,new
            stats['samples']+=1
            stats['max_connections']=max(stats['max_connections'],len(live))
            stats['max_gap']=max(stats['max_gap'],round(now-last,2))
            last=now
        except (OSError,psutil.Error):
            stats['errors']+=1
        stats['elapsed_seconds']=round(time.monotonic()-start,2)
        path=Path('models/windows-soak.json')
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(stats,indent=2))
        if time.monotonic()-start>=seconds:
            print(stats)
            return
        time.sleep(max(0,min(start+seconds,now+interval)-time.monotonic()))

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--seconds',type=int,default=3600)
    parser.add_argument('--interval',type=int,default=5)
    args=parser.parse_args()
    if min(args.seconds,args.interval)<1:parser.error('positive durations required')
    run(args.seconds,args.interval)
