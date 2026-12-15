"""Exercise targeted runtime calls against an in-memory command recorder only."""
import json,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"root/usr/lib/campusnet"))
import virtual as v
calls=[]
objects=set()
def record(*args,**kwargs):
    calls.append(args)
    assert not any("reload" in a or "restart" in a for a in args)
    if args[:2]==("ubus","list"):
        return args[2] if args[2] in objects else ""
    if args[:4]==("ubus","call","network","add_dynamic"):
        data=json.loads(args[4])
        assert data["ifname"]=="vth4" and data["name"]=="wan_vth4"
        objects.add("network.interface."+data["name"])
    elif args[-1]=="remove":
        objects.remove(args[2])
    elif args[-1]=="status":
        return '{"up":false}'
    elif args[0]=="uci":return "15"
    elif args[:3]==("ip","link","add"):
        (v.SYS/"vth4").mkdir()
    elif args[:3]==("ip","link","delete"):
        (v.SYS/"vth4").rmdir()
    return ""
v.command=record
with tempfile.TemporaryDirectory() as tmp:
    v.SYS=Path(tmp)
    v.start_line("wan_vth4","vth4")
    assert v.present("wan_vth4")
    v.stop_line("wan_vth4","vth4")
    assert not objects and not (v.SYS/"vth4").exists()
    assert ("mwan3","ifdown","wan_vth4") in calls
    assert all("vth0" not in str(a) for a in calls)
    assert ("ubus","call","network.interface.wan_vth4","down") in calls
print("Targeted runtime command test passed")

# UCI-managed MACVLANs must have exactly one creator.
calls.clear()
def managed(*args,**kw):
    calls.append(args)
    if args[:2]==("ubus","list"):
        return "network.interface.wan_vth4" if ("ubus","call","network","reload") in calls else ""
    if args[-1]=="status":return '{"pending":true}'
    return ""
v.get=lambda key:"1" if key=="network.cn_vth4.campusnet" else ""
v.command=managed
v.start_line("wan_vth4","vth4")
assert calls.count(("ubus","call","network","reload"))==1
assert not any("add_dynamic" in x or "restart" in x or "ip" in x for x in calls)
print("Single owner test passed")
