#!/usr/bin/python3
import shutil, ipaddress, json, os, re, socketserver, subprocess, threading, time
from pathlib import Path
from localcipher import AESGCM
import virtual, traffic
import portal

STORE=Path("/etc/campusnet-private")
LINES=Path("/etc/campusnet.lines")
SOCK=Path("/var/run/campusnet.sock")
TOOL="/usr/libexec/campusnet"
TYPES={"1":"telecom","2":"cmcc","3":"unicom","5":"xyw","6":"xyw"}
lock=threading.RLock()
work=threading.Lock()
states={}
observed={}
pending=set()

def storefile(path,data):
    virtual.replace(path,data)

def setup():
    STORE.mkdir(mode=0o700,parents=True,exist_ok=True)
    STORE.chmod(0o700)
    key=STORE/"key"
    if not key.exists():
        if (STORE/"vault").exists():
            raise RuntimeError("key_missing")
        storefile(key,os.urandom(32))

def profiles(save=None):
    cipher=AESGCM((STORE/"key").read_bytes())
    p=STORE/"vault"
    if save is not None:
        nonce=os.urandom(12)
        storefile(p,nonce+cipher.encrypt(nonce,json.dumps(save).encode(),b"campusnet-v1"))
        return
    if not p.exists():
        return {}
    data=p.read_bytes()
    return json.loads(cipher.decrypt(data[:12],data[12:],b"campusnet-v1"))

def call(*args):
    return virtual.command(TOOL,*args)

def inventory():
    lines={}
    for line in call("status").splitlines():
        a=line.split()
        if len(a)==6 and a[0]=="line":
            lines[a[1]]=a[2:]
    return lines

def configured():
    if not LINES.exists():
        return {}
    return dict(x.split(":") for x in LINES.read_text().strip().split(",") if ":" in x)

def browser_host():
    if not all(Path(item).exists() for item in portal.LIBS+[portal.ROOT/"runner.js"]):
        raise RuntimeError("no_browser")
    return "local"

def launch(name,profile,addr):
    browser_host()
    client=portal.Portal(profile["dev"],addr)
    try:
        return client.run(profile)
    except (OSError,TimeoutError,portal.http.client.HTTPException):
        return "response_unknown" if client.sent else "transport"
    except RuntimeError as exc:
        if client.sent:return "response_unknown"
        return str(exc) if str(exc) in {"wrong_path","portal_busy","page_http"} else "not_sent"

def state(name,status,miss=0):
    states[name]={"status":status,"miss":miss,"time":int(time.time())}

def probe(name,line):
    status=call("probe",name).split()
    if len(status)==2:
        observed[name]={"auth":status[0],"code":status[1],"addr":line[2],"time":int(time.time())}
    return status

def uid(row):
    return row["account"]+"@"+TYPES[row["type"]]

def occupied(profiles_by_line,name,identity,terminal):
    # Reserve the previous binding until a pending switch succeeds or rolls back.
    return any(uid(row)==identity and row.get("terminal","desktop")==terminal
               for other,r in profiles_by_line.items() if other!=name
               for row in (r,r.get("previous")) if row)

def stage(old,new):
    if old:
        prior=old.get("previous",old)
        if (uid(prior),prior["type"],prior.get("terminal","desktop"))!=(uid(new),new["type"],new.get("terminal","desktop")):
            new["previous"]=prior
            new["paused"]=True
    return new

def switch(name,p,r,line):
    old=r["previous"]
    addr=line[2]
    def current():
        return portal.Portal(r["dev"],addr,inspect=True).identity()
    def wait_for(expected):
        for _ in range(4):
            time.sleep(2)
            if current()==expected:
                return True
        return False
    def save(row):
        rows=configured()
        rows[name]=row["type"]
        before=(STORE/"vault").read_bytes()
        p[name]=row
        profiles(p)
        try:
            storefile(LINES,",".join(k+":"+v for k,v in rows.items()).encode())
        except Exception:
            storefile(STORE/"vault",before)
            raise
    state(name,"switching")
    committed=False
    restore=r.get("edit_restore")
    try:
        who=current()
        if who==uid(old):
            if any(n!=name and uid(x)==who for n,x in p.items()):
                state(name,"shared_session")
                return
            if old["dev"]!=r["dev"]:
                state(name,"mismatch")
                return
            if shutil.disk_usage("/tmp").free<160*1024**2:
                state(name,"no_browser")
                return
            portal.Portal(r["dev"],addr,inspect=True).logout_current(who)
            if not wait_for(None):
                state(name,"logout_failed")
                return
            who=None
        if who is None:
            state(name,"signing")
            launch(name,r,addr)
            if not wait_for(uid(r)):
                who=current()
                if who is None:
                    state(name,"restoring")
                    launch(name,old,addr)
                    if not wait_for(uid(old)):
                        state(name,"switch_failed")
                        return
                    save(old)
                    committed=True
                    state(name,"restored")
                    return
                if who==uid(old) and uid(old)!=uid(r):
                    save(old)
                    committed=True
                    state(name,"restored")
                    return
        if current()!=uid(r):
            state(name,"mismatch")
            return
        r.pop("previous")
        r.pop("edit_restore",None)
        r["paused"]=False
        save(r)
        committed=True
        state(name,"switched")
    except Exception:
        state(name,"switch_failed")
    finally:
        if not committed and restore:
            save(old)
        try:probe(name,line)
        except Exception:observed.pop(name,None)

def defer(name,p,r,reason,attempt):
    # Only a pre-submission failure can enter the retry queue.
    retry=r["auto"] and attempt<3 and not r.get("previous")
    paused=not retry
    if r.get("paused")!=paused:
        r["paused"]=paused
        profiles(p)
    state(name,reason)
    states[name].update(attempt=attempt,delivery="before")
    if retry:states[name]["next"]=int(time.time())+60*(2**attempt)
    else:states[name]["exhausted"]=bool(r["auto"] and attempt>=3)

def check(name,manual=False):
    with work,lock:
        p=profiles()
        r=p.get(name)
        if not r or not manual and (not r["auto"] or r.get("paused")):
            return
        if configured().get(name)!=r["type"]:
            state(name,"type_changed")
            return
        last=states.get(name,{})
        if not manual and last.get("next",0)>int(time.time()):return
        attempt=last.get("attempt",0)+1 if not manual and "next" in last else 0
        try:line=inventory().get(name)
        except (RuntimeError,subprocess.TimeoutExpired):line=None
        if not line or line[0]!=r["dev"] or not line[1].isdigit() or int(line[1])<=0 or line[2]=="-":
            if r.get("previous"):state(name,"not_ready")
            else:defer(name,p,r,"not_ready",attempt)
            return
        addr=str(ipaddress.IPv4Address(line[2]))
        if r.get("previous"):
            if manual:
                switch(name,p,r,line)
            return
        try:status=probe(name,line)
        except (RuntimeError,subprocess.TimeoutExpired):status=None
        if status and status[0]=="authenticated":
            if manual:
                r["paused"]=False
                profiles(p)
            state(name,("existing" if manual else "online") if status[-1]=="200" else "internet")
            return
        if not status or status[0]!="unauthenticated" or status[-1]=="200":
            if status and status[-1]=="200":
                state(name,"unknown")
            else:defer(name,p,r,"probe_failed",attempt)
            return
        misses=states.get(name,{}).get("miss",0)+1
        if not manual and not attempt and misses<2:
            state(name,"confirming",misses)
            return
        # Recheck the interface after the bound portal + Internet probe.
        try:stable=inventory().get(name)
        except (RuntimeError,subprocess.TimeoutExpired):stable=None
        if not stable or stable[:3]!=line[:3]:
            defer(name,p,r,"not_ready",attempt)
            return
        # Fail closed across power loss or an indeterminate response.
        browser_host()
        if not r["paused"]:
            r["paused"]=True
            profiles(p)
        state(name,"signing")
        result=launch(name,r,addr)
        if result in ("transport","portal_busy"):
            defer(name,p,r,result,attempt)
            return
        if result not in ("submitted","response_unknown","response_http"):
            state(name,result)
            states[name].update(attempt=attempt,delivery="after" if result in ("rejected","credentials","session_limit") else "unknown" if result=="captcha" else "before")
            return
        reply=result
        for i in range(3):
            time.sleep(2)
            try:result=probe(name,line)
            except (RuntimeError,subprocess.TimeoutExpired):result=None
            if result and result[0]=="authenticated":
                r["paused"]=False
                profiles(p)
                state(name,"online" if result[-1]=="200" else "internet")
                return
        state(name,"unconfirmed" if reply=="submitted" else reply)
        states[name].update(attempt=attempt,delivery="unknown" if reply=="response_unknown" else "after")

def task(name,manual):
    try:
        check(name,manual)
    except Exception as exc:
        state(name,"no_browser" if str(exc)=="no_browser" else "error")
    finally:
        with lock:
            pending.discard(name)

def schedule(name,manual):
    if name in pending:
        return
    pending.add(name)
    threading.Thread(target=task,args=(name,manual),daemon=True).start()

def watchdog():
    time.sleep(2)
    with lock:
        virtual.sweep_policies()
    while True:
        try:
            with lock:
                for name,r in profiles().items():
                    if r.get("paused") and name not in states:
                        state(name,"paused")
                    if r["auto"] and not r.get("paused"):
                        schedule(name,False)
        except Exception:
            pass
        time.sleep(60)

def profile(name,j,p,creating=False):
    item=[name[4:]] if creating else inventory().get(name)
    if not item or item[0]!=("eth2" if name=="wan" else name[4:]):
        raise RuntimeError("not_ready")
    kind=j.get("type","")
    if kind not in TYPES or (not creating and j.get("action")!="edit" and configured().get(name)!=kind):
        raise RuntimeError("type_changed")
    raw=j.get("account","").strip()
    account=re.sub(r"(?:@(?:telecom|cmcc|unicom|xyw))+$","",raw,flags=re.I)
    old=p.get(name,{})
    terminal=j.get("terminal",old.get("terminal","desktop"))
    if terminal not in ("desktop","mobile"):
        raise RuntimeError("invalid")
    same=(old.get("account")==account and (old.get("type")==kind or j.get("action")=="edit") and old.get("dev")==item[0])
    password=j.get("password","") or (old.get("password") if same else "")
    if not re.fullmatch(r"[^\s@\x00-\x1f]{1,30}",account) or not password or len(password)>30 or any(ord(x)<32 for x in password):
        raise RuntimeError("invalid")
    if j.get("consent") is not True:
        raise RuntimeError("consent")
    if occupied(p,name,account+"@"+TYPES[kind],terminal):
        raise RuntimeError("duplicate")
    return {"account":account,"password":password,"type":kind,"dev":item[0],
            "terminal":terminal,"consent":True,"auto":j.get("auto") is True,"paused":False}

def handle(j):
    op=j["action"]
    name=j.get("name","")
    if op=="traffic":
        if name not in ("on","off"):raise RuntimeError("invalid")
        with lock:
            if name=="on":storefile(traffic.flag,b"1")
            else:traffic.flag.unlink(missing_ok=True)
        return {"ok":True}
    if op=="summary":
        p=profiles()
        try:
            browser_host()
            ready=True
        except Exception:
            ready=False
        return {"ok":True,"traffic":traffic.status(),"ready":ready,"saved":{n:{"account":r["account"],"type":r["type"],
            "terminal":r.get("terminal","desktop"),"auto":r["auto"],"switching":bool(r.get("previous")),"paused":r.get("paused",False)} for n,r in p.items()},
            "states":dict(states),"pending":list(pending),"observed":dict(observed),"serverTime":int(time.time()),
            "owned":[n for n in configured() if virtual.managed(n)]}
    if not re.fullmatch(r"wan(?:_vth(?:[0-9]|1[0-8]))?",name):
        raise RuntimeError("protected")
    if op=="reveal":
        row=profiles().get(name)
        if not row or row["account"]!=j.get("account"):
            return {"ok":False,"code":"invalid"}
        return {"ok":True,"password":row["password"]}
    if not lock.acquire(False):
        raise RuntimeError("busy")
    try:
        if name in pending:
            raise RuntimeError("busy")
        p=profiles()
        if op=="edit":
            old=p.get(name)
            rows=configured()
            if name not in rows or (old and rows[name]!=old["type"]):
                raise RuntimeError("type_changed")
            new=stage(old,profile(name,j,p))
            if old and old["password"]!=new["password"] and not new.get("previous"):
                new["previous"]=old.get("previous",old)
            login=not old or bool(new.get("previous"))
            if login:
                if j.get("confirm") is not True:
                    raise RuntimeError("type_changed")
                browser_host()
                if not old and not j.get("password"):raise RuntimeError("invalid")
                new["paused"]=True
                if old:
                    new["edit_restore"]=True
            elif old["auto"]==new["auto"]:
                new["paused"]=old.get("paused",False)
            rows[name]=new["type"]
            profiles({**p,name:new})
            try:
                if configured()!=rows:
                    storefile(LINES,",".join(k+":"+v for k,v in rows.items()).encode())
            except Exception:
                profiles(p)
                raise
            state(name,"saved" if login else "updated")
            if login:
                schedule(name,True)
            return {"ok":True,"login":login}
        if op in ("saveprofile","signin"):
            if op=="signin":
                browser_host()
            p[name]=stage(p.get(name),profile(name,j,p))
            p[name]["paused"]=True
            profiles(p)
            state(name,"saved")
            if op=="signin":
                schedule(name,True)
        elif op=="provider":
            kind=j.get("type","")
            rows=configured()
            if name not in p or kind not in TYPES or rows.get(name)!=p[name]["type"]:
                raise RuntimeError("type_changed")
            if occupied(p,name,p[name]["account"]+"@"+TYPES[kind],p[name].get("terminal","desktop")):
                raise RuntimeError("duplicate")
            original=(STORE/"vault").read_bytes()
            rows[name]=kind
            previous=p[name]
            updated={k:v for k,v in previous.items() if k!="previous"}
            updated["type"]=kind
            p[name]=stage(previous,updated)
            profiles(p)
            try:
                storefile(LINES,",".join(k+":"+v for k,v in rows.items()).encode())
            except Exception:
                storefile(STORE/"vault",original)
                raise
            state(name,"provider_saved")
        elif op=="forget":
            if p.pop(name,None):
                profiles(p)
            states.pop(name,None)
            observed.pop(name,None)
        elif op in ("create","destroy"):
            rows=configured()
            remove=op=="destroy"
            if name=="wan" or "wan" not in rows or (remove and name not in rows):
                raise RuntimeError("protected")
            if re.search(r"(?m)^selected ",call("status")):
                raise RuntimeError("busy")
            if remove:
                rows.pop(name)
                p.pop(name,None)
            else:
                if len(rows)>=20 or len(inventory())>=20 or name in rows or name in p:
                    raise RuntimeError("conflict")
                browser_host()
                p[name]=profile(name,j,p,creating=True)
                rows[name]=p[name]["type"]
            def finish():
                profiles(p)
                storefile(LINES,",".join(k+":"+rows[k] for k in sorted(rows)).encode())
            virtual.apply(name,remove,[LINES,STORE/"vault"],finish)
            states.pop(name,None)
            observed.pop(name,None)
            if not remove:
                schedule(name,True)
        else:
            raise RuntimeError("invalid")
        return {"ok":True}
    finally:
        lock.release()

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        try:
            result=handle(json.loads(self.rfile.readline(8192)))
        except Exception as exc:
            safe={"invalid","type_changed","not_ready","busy","duplicate","protected","conflict",
                  "consent","no_browser","mapping","pending","in_use","tracking","zone","rollback","repair","network"}
            result={"ok":False,"code":str(exc) if str(exc) in safe else "error"}
        self.wfile.write(json.dumps(result).encode()+b"\n")

if __name__=="__main__":
    os.umask(0o077)
    setup()
    SOCK.unlink(missing_ok=True)
    with socketserver.ThreadingUnixStreamServer(str(SOCK),Handler) as server:
        threading.Thread(target=watchdog,daemon=True).start()
        server.serve_forever()
