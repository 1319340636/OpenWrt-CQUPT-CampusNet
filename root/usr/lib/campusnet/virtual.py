"""Manage netifd and explicitly recognized legacy eth2 macvlans."""
import json, os, re, subprocess, time, tempfile
from pathlib import Path

def command(*args, text=None, optional=False):
    p=subprocess.run(args,input=text,capture_output=True,text=True,timeout=35)
    if p.returncode and not optional:
        raise RuntimeError("network")
    return p.stdout.strip() if not p.returncode else ""

def get(key):
    return command("uci","-q","get",key,optional=True)

def replace(path,content):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name,path)

def transaction(lines,check,config_dir=Path("/etc/config"),extra=(),before=lambda:None,finish=lambda:None,undo=lambda:None,precommit=lambda:None,unwind=lambda:None):
    keys=("network","firewall","mwan3")
    if any(command("uci","changes",key) for key in keys):
        raise RuntimeError("pending")
    backups={config_dir/k:(config_dir/k).read_bytes() for k in keys}
    backups.update({p:p.read_bytes() if p.exists() else None for p in extra})
    modes={p:p.stat().st_mode & 0o777 for p in backups if p.exists()}
    with tempfile.TemporaryDirectory() as tmp:
        args=("uci","-t",tmp)
        for line in lines:
            command(*args,*line.split(" ",1))
        if any((path.read_bytes() if path.exists() else None)!=raw for path,raw in backups.items()):
            raise RuntimeError("pending")
        try:
            precommit()
            for k in keys:
                command(*args,"commit",k)
            before()
            for _ in range(55):
                if check():
                    finish()
                    return
                time.sleep(1)
            raise RuntimeError("not_ready")
        except Exception:
            failed=False
            try:
                unwind()
            except Exception:
                failed=True
            for path,raw in backups.items():
                if raw is None:
                    path.unlink(missing_ok=True)
                else:
                    replace(path,raw)
                    path.chmod(modes[path])
            try:
                undo()
            except Exception:
                failed=True
            if failed:
                raise RuntimeError("repair") from None
            raise RuntimeError("rollback") from None

RC=Path("/etc/rc.local")
SYS=Path("/sys/class/net")

def legacy_block(d):
    return "ip link add link eth2 name "+d+" type macvlan\nifconfig "+d+" up"

def legacy(d):
    return RC.exists() and ("\n"+RC.read_text()+"\n").count("\n"+legacy_block(d)+"\n")==1

def managed(name):
    if not re.fullmatch(r"wan_vth(?:[0-9]|1[0-8])",name):
        return False
    d=name[4:]
    net="network."+name
    dev="network.cn_"+d
    if (get(net+".device") or get(net+".ifname"))!=d or get(net+".proto")!="dhcp":
        return False
    if legacy(d):
        return not get(dev) and get("mwan3."+name+"_m1_w1.interface")==name
    return (get(net+".campusnet")=="1" and get(dev+".name")==d and
            get(dev+".ifname")=="eth2" and get(dev+".type")=="macvlan" and
            get(dev+".campusnet")=="1" and get("mwan3."+name+".campusnet")=="1")

def plan(name,remove=False):
    if not re.fullmatch(r"wan_vth(?:[0-9]|1[0-8])",name):
        raise RuntimeError("protected")
    d=name[4:]
    dev="network.cn_"+d
    net="network."+name
    mw="mwan3."+name
    member=name+"_m1_w1"
    only=name+"_only"
    zone="cn"+d
    fw="firewall."+zone
    bal="mwan3.balanced.use_member"
    if remove and not managed(name):
        raise RuntimeError("protected")
    if (get("network.wan.device") or get("network.wan.ifname"))!="eth2" or get("mwan3.wan")!="interface":
        raise RuntimeError("mapping")
    if get("mwan3.default_rule.use_policy")!="balanced" or get("mwan3.balanced")!="policy" or "wan_m1_w3" not in get(bal).split():
        raise RuntimeError("mapping")
    zones=re.findall(r"^firewall\.([\w]+|@zone\[\d+\])=zone$",command("uci","show","firewall"),re.M)
    fields=["firewall."+z+".network" for z in zones]
    matched=[k for k in fields if name in get(k).split()]
    slot="mwan3.cn_slot"+d[3:]
    shared="firewall.campuswan"
    reserve=get(slot)
    if reserve and (remove or reserve!="interface" or get(slot+".enabled")!="0" or get(slot+".reserved")!=name):
        raise RuntimeError("conflict")
    if remove:
        if len(matched)!=1:
            raise RuntimeError("zone")
        field=matched[0]
        lines=[]
        if field==fw+".network":
            if get(field)!=name or get(fw+".campusnet")!="1" or get(fw+"_out.dest")!=zone or get(fw+"_out.campusnet")!="1":
                raise RuntimeError("protected")
            lines+=["delete "+fw+"_out","delete "+fw]
        else:
            rest=[v for v in get(field).split() if v!=name]
            if not all(re.fullmatch(r"\w+",v) for v in rest):
                raise RuntimeError("zone")
            lines+=["set "+field+"="+" ".join(rest) if rest else "delete "+field]
        for row in command("uci","show","mwan3").splitlines():
            key,_,value=row.partition("=")
            tokens=value.replace("'","").split()
            if ((key.endswith(".interface") and name in tokens and key!=mw+"_m1_w1.interface") or
                (key.endswith(".use_member") and member in tokens and key not in (bal,mw+"_only.use_member")) or
                (key.endswith(".use_policy") and only in tokens)):
                raise RuntimeError("in_use")
        if get(mw+"_m1_w1"):
            if get(mw+"_m1_w1.interface")!=name or member not in get(bal).split():
                raise RuntimeError("in_use")
            lines+=["del_list "+bal+"="+member,"delete "+mw+"_m1_w1"]
        if get(mw+"_only"):
            if get(mw+"_only.use_member")!=member:
                raise RuntimeError("in_use")
            lines+=["delete "+mw+"_only"]
        # This MWAN3 release numbers tables by interface order. Never shift a live slot.
        if get(mw)!="interface" or get(mw+".flush_conntrack") not in ("","never"):
            raise RuntimeError("protected")
        lines+=["set "+mw+".enabled=0","set "+mw+".reserved="+name,"rename "+mw+"="+slot.split(".")[1]]
        return lines+["delete "+net]+([] if legacy(d) else ["delete "+dev])
    if (matched or any(get(k) for k in (net,dev,mw,mw+"_m1_w1",mw+"_only",fw,fw+"_out")) or
        member in get(bal).split() or (SYS/d).exists() or
        (RC.exists() and re.search(r"\b"+d+r"\b",RC.read_text())) or
        re.search(r"\.(name|device|ifname)='"+d+r"'$",command("uci","show","network"),re.M)):
        raise RuntimeError("conflict")
    if not any(get(k[:-7]+"name")=="lan" for k in fields):
        raise RuntimeError("zone")
    lines=[]
    if reserve:
        lines+=["rename "+slot+"="+name,"delete "+mw+".reserved"]
        if get(slot+".track_ip"):
            lines.append("delete "+mw+".track_ip")
    if get(shared):
        expected={"":"zone",".name":"campuswan",".campusnet":"1",".input":"REJECT",".forward":"REJECT",
                  ".output":"ACCEPT",".masq":"1","_out":"forwarding","_out.src":"lan","_out.dest":"campuswan","_out.campusnet":"1"}
        if any(get(shared+k)!=v for k,v in expected.items()):
            raise RuntimeError("zone")
    else:
        if get(shared+"_out") or any(get(k[:-7]+"name")=="campuswan" for k in fields):
            raise RuntimeError("zone")
        lines+=["set "+shared+k+"="+v for k,v in {"":"zone",".name":"campuswan",".campusnet":"1",
            ".input":"REJECT",".forward":"REJECT",".output":"ACCEPT",".masq":"1",".mtu_fix":"1",
            "_out":"forwarding","_out.src":"lan","_out.dest":"campuswan","_out.campusnet":"1"}.items()]
    peers=get(shared+".network").split()
    if any(not re.fullmatch(r"wan_vth(?:[0-9]|1[0-8])",x) for x in peers):
        raise RuntimeError("zone")
    lines.append("set "+shared+".network="+" ".join(peers+[name]))
    used=set(re.findall(r"\.metric='(\d+)'",command("uci","show","network")))
    metric=next(str(i) for i in range(11,250) if str(i) not in used)
    tracks=[x for x in get("mwan3.wan.track_ip").split() if re.fullmatch(r"[0-9.]+",x)]
    if not tracks:
        raise RuntimeError("tracking")
    weight=get("mwan3.wan_m1_w3.weight")
    if not weight.isdigit():
        raise RuntimeError("mapping")
    entries={dev:"device",dev+".name":d,dev+".type":"macvlan",dev+".ifname":"eth2",
        dev+".mode":"vepa",dev+".campusnet":"1",net:"interface",net+(".device" if get("network.wan.device") else ".ifname"):d,net+".proto":"dhcp",
        net+".metric":metric,net+".peerdns":"0",net+".campusnet":"1",
        mw:"interface",mw+".enabled":"1",mw+".family":"ipv4",mw+".campusnet":"1",
        mw+".flush_conntrack":"never",mw+".initial_state":"offline",mw+".track_method":"ping",mw+".reliability":"1",
        mw+"_m1_w1":"member",mw+"_m1_w1.interface":name,mw+"_m1_w1.metric":"1",mw+"_m1_w1.weight":weight,
        mw+"_only":"policy",mw+"_only.last_resort":"default"}
    return (lines+["set "+k+"="+v for k,v in entries.items()]+["add_list "+mw+".track_ip="+x for x in tracks]+
            ["add_list "+mw+"_only.use_member="+member,"add_list "+bal+"="+member])


# Called only while the target still owns its original UCI slot.
CLEAN=""" . /lib/functions.sh
. /lib/functions/network.sh
. /lib/mwan3/mwan3.sh
config_load mwan3
mwan3_lock
trap 'mwan3_unlock' EXIT
mwan3_init
mwan3_delete_iface_rules "$1"
mwan3_delete_iface_route "$1"
mwan3_delete_iface_iptables "$1"
exit 0
"""

def present(name):
    return bool(command("ubus","list","network.interface."+name,optional=True))

def wait_until(test):
    for _ in range(20):
        if test():
            return
        time.sleep(.25)
    raise RuntimeError("not_ready")

def stop_line(name,d):
    obj="network.interface."+name
    if present(name):
        command("ubus","call",obj,"down")
        wait_until(lambda:not present(name) or not json.loads(command("ubus","call",obj,"status")).get("up"))
    command("mwan3","ifdown",name)
    command("sh","-c",CLEAN,"campusnet",name)
    if present(name):
        command("ubus","call",obj,"remove")
        wait_until(lambda:not present(name))
    if (SYS/d).exists():
        command("ip","link","delete",d)

def start_line(name,d,mac=None):
    # UCI MACVLANs are exclusively owned by netifd. A second ip link add
    # leaves an orphan and DEVICE_CLAIM_FAILED on the next config refresh.
    if get("network.cn_"+d+".campusnet")=="1":
        if not present(name):
            command("ubus","call","network","reload")
        wait_until(lambda:present(name))
        obj="network.interface."+name
        info=json.loads(command("ubus","call",obj,"status"))
        if not info.get("up") and not info.get("pending"):
            command("ubus","call",obj,"up")
        return
    if not (SYS/d).exists():
        command("ip","link","add","link","eth2","name",d,*(["address",mac] if mac else []),"type","macvlan","mode","vepa")
    command("ip","link","set",d,"up")
    if not present(name):
        payload={"name":name,"ifname":d,"proto":"dhcp","metric":int(get("network."+name+".metric")),
                 "peerdns":get("network."+name+".peerdns")!="0"}
        command("ubus","call","network","add_dynamic",json.dumps(payload))
    else:
        command("ubus","call","network.interface."+name,"up")
    # netifd emits ifup; 15-mwan3 and 20-firewall consume it.

def apply(name,remove,extra,finish):
    lines=plan(name,remove)
    d=name[4:]
    device=SYS/d
    old=remove and legacy(d)
    mac=None
    if not remove and present(name):
        raise RuntimeError("conflict")
    if remove and device.exists():
        link=command("ip","-d","link","show",d)
        if d+"@eth2:" not in link or "macvlan mode" not in link:
            raise RuntimeError("protected")
        mac=(device/"address").read_text().strip()
    touched=False
    def precommit():
        nonlocal touched
        if remove:
            touched=True
            stop_line(name,d)
    def before():
        nonlocal touched
        if old:
            mode=RC.stat().st_mode & 0o777
            replace(RC,RC.read_bytes().replace(legacy_block(d).encode(),b"",1))
            RC.chmod(mode)
        if not remove:
            touched=True
            start_line(name,d)
    def unwind():
        if touched and not remove and (present(name) or device.exists()):
            stop_line(name,d)
    def undo():
        if touched and remove:
            start_line(name,d,mac)
        elif touched and not remove:
            command("ubus","call","network","reload")
    prior=set(re.findall(r"\biif (eth2|vth(?:[0-9]|1[0-8])) lookup [1-9]",command("ip","-4","rule")))-{d}
    settled=[]
    def ready():
        included=name+"_m1_w1" in get("mwan3.balanced.use_member").split()
        if remove:
            return not included and not device.exists() and not present(name) and not get("network."+name)
        rules=command("ip","-4","rule")
        fw=command("iptables","-S","INPUT",optional=True)
        incoming=[row.split()[-1] for row in fw.splitlines() if " -i "+d+" " in row]
        info=json.loads(command("ubus","call","network.interface."+name,"status",optional=True) or "{}")
        online=command("mwan3","interfaces",optional=True)
        addresses=command("ip","-4","-o","addr","show","dev",d,optional=True)
        routes=re.search(r"\biif "+d+r" lookup ([1-9]\d*)",rules)
        good=(included and device.exists() and managed(name) and
                bool(command("ip","-4","-o","addr","show","dev",d,optional=True)) and
                re.search(r"\biif "+d+r" lookup [1-9]",rules) and
                "zone_campuswan_input" in incoming and "zone_lan_input" not in incoming and
                info.get("up") and not info.get("dynamic") and info.get("l3_device")==d
            and routes and re.search(r"^default .*\bdev "+d+r"\b",command("ip","-4","route","show","table",routes[1],optional=True),re.M)
            and re.search(r"interface "+name+r" is (?:online|offline) and tracking is active",online))
        if not good:
            settled.clear()
            return False
        # Wait for pre-existing MWAN rule slots to return after hotplug.
        now=set(re.findall(r"\biif (eth2|vth(?:[0-9]|1[0-8])) lookup [1-9]",rules))
        signature=(addresses.split("scope")[0],routes[1])
        if not prior.issubset(now):
            settled.clear()
            return False
        if not settled or settled[0]!=signature:
            settled[:]=[signature,time.monotonic()]
        return time.monotonic()-settled[1]>=5
    transaction(lines,ready,extra=list(extra)+([RC] if old else []),before=before,finish=finish,
                undo=undo,precommit=precommit,unwind=unwind)

    # Cleanup belongs after commit. A busy chain must never undo a deletion.
    if remove:
        sweep_policies(name)

def policy_delete(name,table):
    if not re.fullmatch(r"wan_vth(?:[0-9]|1[0-8])",name):
        return ""
    chain="mwan3_policy_"+name+"_only"
    lines=table.splitlines()
    if "-N "+chain not in lines:
        return ""
    if any(re.search(r" (?:-j|-g) "+chain+r"(?: |$)",row) for row in lines):
        return ""
    prefix="-A "+chain+" "
    rules=[row for row in lines if row.startswith(prefix)]
    expected=prefix+"-m mark --mark 0x0/0x3f00 -m comment --comment default -j MARK --set-xmark 0x3f00/0x3f00"
    if rules and rules!=[expected]:
        return ""
    # -D by exact specification, never flush. A raced reference or extra rule
    # makes -X fail before COMMIT, leaving the previous table intact.
    return "\n".join(["*mangle",*["-D"+r[2:] for r in rules],"-X "+chain,"COMMIT",""])

def sweep_policies(target=None):
    try:
        table=command("iptables","-w","3","-t","mangle","-S")
        for name in re.findall(r"^-N mwan3_policy_(wan_vth(?:[0-9]|1[0-8]))_only$",table,re.M):
            if target is not None and name!=target:
                continue
            batch=policy_delete(name,table)
            if not batch or (SYS/name[4:]).exists() or present(name):
                continue
            slot="mwan3.cn_slot"+name[7:]
            if get(slot)!="interface" or get(slot+".enabled")!="0" or get(slot+".reserved")!=name:
                continue
            if target is None and get(slot+".campusnet")!="1":
                continue
            if any(command("uci","changes",k) for k in ("network","mwan3")):
                continue
            net=command("uci","show","network")
            mw=command("uci","show","mwan3")
            if re.search(r"^network\.(?:"+name+"|cn_"+name[4:]+r")[.=]",net,re.M):
                continue
            if any(re.search(r"(?<!\w)"+name+r"(?!\d)",row) and row!=slot+".reserved='"+name+"'" for row in mw.splitlines()):
                continue
            command("iptables-restore","-w","3","-n",text=batch)
    except (RuntimeError,OSError,subprocess.SubprocessError):
        try:command("logger","-t","campusnet","Unused policy cleanup deferred",optional=True)
        except (OSError,subprocess.SubprocessError):pass
